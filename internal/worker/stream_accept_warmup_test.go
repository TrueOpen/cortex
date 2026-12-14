package worker

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/kvmirror"
	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

// warmingHold holds every profile while on is set.
type warmingHold struct{ on bool }

func (h *warmingHold) WorkerProfileHold(modelID string, profileVersion uint32) error {
	if h.on {
		return fmt.Errorf("%w: profile %s@%d", handraise.ErrProfileTokenizerWarming, modelID, profileVersion)
	}
	return nil
}

// A Builder-pushed order (V1 pre-dispatch stream) for a profile whose
// tokenizer is on its first load is refused like an admission brake -- 503
// with the brake header, so the Builder fails over at once -- and the next
// ticket for it is accepted once the load ended.
func TestPreDispatchStreamAcceptWaitsForTheProfileTokenizer(t *testing.T) {
	const (
		chainID    = "trueopen-devnet-1"
		nexusAddr  = "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut"
		workerAddr = "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc"
	)
	nexusPriv, err := secp256k1.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	segRing, err := segmentring.NewSegmentRingBuffer(segmentring.RingConfig{MaxRAMBytes: 8 << 20, MaxNVMeSpoolBytes: 8 << 20, SpoolDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer segRing.Close()
	kvRing, err := kvmirror.NewInFlightKVRing(kvmirror.InFlightKVRingConfig{KVBytesPerToken: 64, MaxTokens: 4096})
	if err != nil {
		t.Fatal(err)
	}
	gate := handraise.NewNodeCapabilityGate(handraise.LocalNodeCapabilities{Operator: workerAddr}, segRing, kvRing)
	hold := &warmingHold{on: true}
	gate.SetWorkerProfileHold(hold)
	acceptor, err := NewPreDispatchStreamAcceptor(chainID, workerAddr, segRing, kvRing, gate)
	if err != nil {
		t.Fatal(err)
	}
	ticket := func(seq uint64) dispatch.PreDispatchTicket {
		tk := dispatch.PreDispatchTicket{
			ChainID: chainID, SessionID: sha256.Sum256([]byte("s")), SubLeaseDigest: sha256.Sum256([]byte("l")),
			NexusOperator: nexusAddr, WorkerOperator: workerAddr, TicketSeq: seq, MaxFeeMicro: 1, MaxAuditWorkTokens: 128,
			IssuedHeight: 500, ExpiryHeight: 600, InputPromptHash: sha256.Sum256([]byte("p")),
		}
		if err := tk.Sign(nexusPriv); err != nil {
			t.Fatal(err)
		}
		return tk
	}
	req := func(seq uint64) StreamAcceptRequest {
		return StreamAcceptRequest{Ticket: ticket(seq), NexusPubCompressed: nexusPriv.PubKey().SerializeCompressed(), CurrentHeight: 550,
			Profile: handraise.ProfileSpec{ModelID: "qwen", ProfileVersion: 1}}
	}

	rec := httptest.NewRecorder()
	_, err = acceptor.AcceptAndFlushHeader(context.Background(), rec, req(1))
	if !errors.Is(err, handraise.ErrProfileTokenizerWarming) || rec.Code != http.StatusServiceUnavailable ||
		rec.Header().Get(HeaderAdmissionBrake) != "1" || rec.Header().Get(HeaderStreamAccepted) != "" {
		t.Fatalf("while the tokenizer loads: code=%d err=%v headers=%v, want 503 brake ErrProfileTokenizerWarming", rec.Code, err, rec.Header())
	}

	hold.on = false
	rec = httptest.NewRecorder()
	lease, err := acceptor.AcceptAndFlushHeader(context.Background(), rec, req(2))
	if err != nil || rec.Header().Get(HeaderStreamAccepted) != HeaderStreamAcceptedValue {
		t.Fatalf("after the load: %v (code %d), want accepted", err, rec.Code)
	}
	if err := lease.MarkDone(); err != nil {
		t.Fatal(err)
	}
}
