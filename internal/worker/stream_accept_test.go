package worker

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/kvmirror"
	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestPreDispatchStreamAcceptSub5msHeaderFlushAndAdmissionBrake(t *testing.T) {
	const (
		chainID    = "trueopen-devnet-1"
		nexusAddr  = "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut"
		workerAddr = "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc"
		otherAddr  = "trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe"
	)

	nexusPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	nexusPub := nexusPriv.PubKey().SerializeCompressed()

	segRing, err := segmentring.NewSegmentRingBuffer(segmentring.RingConfig{
		MaxRAMBytes:       8 << 20,
		MaxNVMeSpoolBytes: 8 << 20,
		SpoolDir:          t.TempDir(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer segRing.Close()

	kvRing, err := kvmirror.NewInFlightKVRing(kvmirror.InFlightKVRingConfig{
		KVBytesPerToken: 64,
		MaxTokens:       4096, // fits 1 stream of 4096 worst-case tokens!
	})
	if err != nil {
		t.Fatal(err)
	}

	capGate := handraise.NewNodeCapabilityGate(handraise.LocalNodeCapabilities{
		Operator:         workerAddr,
		EnvClassID:       "sm90_h100_80gb",
		KVCacheDtype:     "bfloat16",
		EngineLaunchArgs: []string{"--kv-cache-dtype", "bfloat16"},
		QuantSpheres:     map[string]bool{dispatch.QuantSphereW8A8G128: true},
		Tracks:           map[string]bool{dispatch.TrackSLP9: true},
	}, segRing, kvRing)

	acceptor, err := NewPreDispatchStreamAcceptor(chainID, workerAddr, segRing, kvRing, capGate)
	if err != nil {
		t.Fatal(err)
	}

	profile := handraise.ProfileSpec{
		ModelID:            "qwen38-27b-fp8",
		ModelName:          "Qwen3.8-27B-FP8",
		ProfileVersion:     2,
		FromHeight:         500,
		QuantSphere:        dispatch.QuantSphereW8A8G128,
		Track:              dispatch.TrackSLP9,
		RequiredEnvClassID: "sm90_h100_80gb",
	}

	makeTicket := func(seq uint64, worker string, tokens uint64, issued, expiry uint64) dispatch.PreDispatchTicket {
		tk := dispatch.PreDispatchTicket{
			ChainID:            chainID,
			SessionID:          sha256.Sum256([]byte("session-1")),
			SubLeaseDigest:     sha256.Sum256([]byte("sublease-1")),
			NexusOperator:      nexusAddr,
			WorkerOperator:     worker,
			TicketSeq:          seq,
			MaxFeeMicro:        50_000,
			MaxAuditWorkTokens: tokens,
			IssuedHeight:       issued,
			ExpiryHeight:       expiry,
			InputPromptHash:    sha256.Sum256([]byte("prompt")),
		}
		if err := tk.Sign(nexusPriv); err != nil {
			t.Fatalf("Sign ticket: %v", err)
		}
		return tk
	}

	// Stand up real HTTP streaming server where model generation sleeps 120ms AFTER AcceptAndFlushHeader.
	// Client MUST receive HTTP 200 + X-TrueOpen-Stream-Accepted: 1 well before 120ms (in < 5ms local / < 25ms HTTP stack)!
	ticket1 := makeTicket(1, workerAddr, 4096, 500, 600)
	latencyCh := make(chan time.Duration, 1)
	bodyUnblock := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lease, err := acceptor.AcceptAndFlushHeader(r.Context(), w, StreamAcceptRequest{
			Ticket:             ticket1,
			NexusPubCompressed: nexusPub,
			CurrentHeight:      550,
			Profile:            profile,
		})
		if err != nil {
			return
		}
		latencyCh <- lease.AcceptLatency
		<-bodyUnblock
		_, _ = w.Write([]byte("data: [DONE]\n\n"))
	}))
	defer srv.Close()

	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatalf("HTTP Get: %v", err)
	}
	// Notice bodyUnblock has NOT been closed yet! If Flush() worked immediately, http.Get already returned headers!
	if resp.StatusCode != http.StatusOK || resp.Header.Get(HeaderStreamAccepted) != HeaderStreamAcceptedValue {
		close(bodyUnblock)
		resp.Body.Close()
		t.Fatalf("expected 200 with X-TrueOpen-Stream-Accepted: 1 before inference started, got status=%d hdr=%q",
			resp.StatusCode, resp.Header.Get(HeaderStreamAccepted))
	}
	serverSideLatency := <-latencyCh
	// The <5ms budget is a wall-clock property of an uninstrumented build; under the
	// race detector it is logged, and every functional check below still runs.
	if serverSideLatency > StreamAcceptFastAckTarget && raceDetectorOn {
		t.Logf("server-side AcceptLatency=%s over the <5ms target under the race detector (not enforced)", serverSideLatency)
	} else if serverSideLatency > StreamAcceptFastAckTarget {
		close(bodyUnblock)
		resp.Body.Close()
		t.Fatalf("server-side AcceptLatency=%s exceeded <5ms target!", serverSideLatency)
	}
	close(bodyUnblock)
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()

	// Now InFlightKVRing is 100% reserved (4096/4096 tokens) -> AdmissionBrake is active!
	// A 2nd ticket MUST immediately receive 503 Service Unavailable with X-TrueOpen-Admission-Brake: 1 (for Nexus 150ms fast failover)
	// and NO X-TrueOpen-Stream-Accepted header!
	ticket2 := makeTicket(2, workerAddr, 256, 500, 600)
	rec2 := httptest.NewRecorder()
	_, err = acceptor.AcceptAndFlushHeader(context.Background(), rec2, StreamAcceptRequest{
		Ticket:             ticket2,
		NexusPubCompressed: nexusPub,
		CurrentHeight:      550,
		Profile:            profile,
	})
	if err == nil || rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 Service Unavailable when InFlightKVRing full, got code=%d err=%v", rec2.Code, err)
	}
	if rec2.Header().Get(HeaderStreamAccepted) != "" || rec2.Header().Get(HeaderAdmissionBrake) != "1" {
		t.Fatalf("unexpected headers on AdmissionBrake 503: %+v", rec2.Header())
	}

	// Release stream 1 reservation -> AdmissionBrake clears!
	t1Digest, _ := ticket1.Digest()
	if err := kvRing.AbortEmptyOrHaltedStream(t1Digest, false); err != nil {
		t.Fatal(err)
	}

	// Replay of ticket 1 MUST fail with ErrPreDispatchReplay (409 Conflict)!
	recReplay := httptest.NewRecorder()
	_, err = acceptor.AcceptAndFlushHeader(context.Background(), recReplay, StreamAcceptRequest{
		Ticket:             ticket1,
		NexusPubCompressed: nexusPub,
		CurrentHeight:      550,
		Profile:            profile,
	})
	if !errors.Is(err, ErrPreDispatchReplay) || recReplay.Code != http.StatusConflict {
		t.Fatalf("expected 409 replay rejection, got code=%d err=%v", recReplay.Code, err)
	}

	// Wrong worker operator -> 403 Forbidden!
	ticketWrongWorker := makeTicket(3, otherAddr, 256, 500, 600)
	recWrong := httptest.NewRecorder()
	_, err = acceptor.AcceptAndFlushHeader(context.Background(), recWrong, StreamAcceptRequest{
		Ticket:             ticketWrongWorker,
		NexusPubCompressed: nexusPub,
		CurrentHeight:      550,
		Profile:            profile,
	})
	if !errors.Is(err, ErrPreDispatchWrongWorker) || recWrong.Code != http.StatusForbidden {
		t.Fatalf("expected wrong worker rejection, got code=%d err=%v", recWrong.Code, err)
	}

	// Ticket2 now succeeds cleanly after brake cleared!
	rec2Retry := httptest.NewRecorder()
	lease2, err := acceptor.AcceptAndFlushHeader(context.Background(), rec2Retry, StreamAcceptRequest{
		Ticket:             ticket2,
		NexusPubCompressed: nexusPub,
		CurrentHeight:      550,
		Profile:            profile,
	})
	if err != nil || rec2Retry.Header().Get(HeaderStreamAccepted) != "1" {
		t.Fatalf("expected ticket 2 accepted after brake cleared: %v", err)
	}
	if err := lease2.MarkDone(); err != nil {
		t.Fatal(err)
	}
}
