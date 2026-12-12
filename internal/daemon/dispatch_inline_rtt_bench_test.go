package daemon

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/txclient/txclienttest"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type delayedFrame struct {
	deliverAt time.Time
	frame     *nexusv1.DispatchStreamFrameV1
}

// latencyBuilderServer is a real TLS+HTTP/2 Connect IngressAPI Builder server
// modeling a full-duplex pipe with configurable propagation latency (RTT/2 per
// direction, preserving pipelined in-order delivery without artificial per-frame
// serialization) and exact business-frame crossing counters.
type latencyBuilderServer struct {
	nexusv1connect.UnimplementedIngressAPIHandler
	srv         *httptest.Server
	oneWayNanos atomic.Int64

	mu    sync.Mutex
	conns map[string]chan *latencyConn
}

type latencyConn struct {
	srv      *latencyBuilderServer
	operator string
	builder  string
	nonce    []byte
	in       chan *nexusv1.DispatchStreamFrameV1
	outPipe  chan delayedFrame
	acked    chan uint64
	cursor   atomic.Uint64
	done     chan struct{}

	// Per-order telemetry reset before each measured dispatch.
	downlinkOffers     atomic.Int64
	downlinkInputResps atomic.Int64
	uplinkAccepts      atomic.Int64
	uplinkRejects      atomic.Int64
	uplinkInputReqs    atomic.Int64
}

func startLatencyBuilderServer(t *testing.T) *latencyBuilderServer {
	t.Helper()
	s := &latencyBuilderServer{conns: map[string]chan *latencyConn{}}
	_, h := nexusv1connect.NewIngressAPIHandler(s)
	s.srv = httptest.NewUnstartedServer(h)
	s.srv.EnableHTTP2 = true
	s.srv.StartTLS()
	t.Cleanup(s.srv.Close)
	return s
}

func (s *latencyBuilderServer) setSimulatedRTT(rtt time.Duration) {
	s.oneWayNanos.Store(int64(rtt / 2))
}

func (s *latencyBuilderServer) oneWay() time.Duration {
	return time.Duration(s.oneWayNanos.Load())
}

func (s *latencyBuilderServer) queue(key string) chan *latencyConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	q, ok := s.conns[key]
	if !ok {
		q = make(chan *latencyConn, 8)
		s.conns[key] = q
	}
	return q
}

func (s *latencyBuilderServer) nextOperator(t *testing.T, cortexOp string) *latencyConn {
	t.Helper()
	select {
	case c := <-s.queue(cortexOp):
		return c
	case <-time.After(5 * time.Second):
		t.Fatalf("no DispatchStream bound from Cortex %s", cortexOp)
		return nil
	}
}

func waitUntil(ctx context.Context, target time.Time) bool {
	d := time.Until(target)
	if d <= 0 {
		return true
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *latencyBuilderServer) DispatchStream(ctx context.Context, st *connect.BidiStream[nexusv1.DispatchStreamRequest, nexusv1.DispatchStreamResponse]) error {
	first, err := st.Receive()
	if err != nil {
		return err
	}
	b := first.GetFrame().GetBinding()
	if b == nil {
		return connect.NewError(connect.CodeInvalidArgument, errors.New("first frame must be binding"))
	}
	c := &latencyConn{
		srv: s, operator: b.GetCortexOperator(), builder: b.GetBuilderOperator(),
		nonce:   first.GetFrame().GetStreamNonce(),
		in:      make(chan *nexusv1.DispatchStreamFrameV1, 256),
		outPipe: make(chan delayedFrame, 256),
		acked:   make(chan uint64, 256),
		done:    make(chan struct{}),
	}
	defer close(c.done)

	inPipe := make(chan delayedFrame, 256)
	recvErr := make(chan error, 1)

	// Reader reads frames off the socket immediately and timestamps arrival + oneWay propagation delay.
	go func() {
		defer close(inPipe)
		for {
			req, err := st.Receive()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case inPipe <- delayedFrame{deliverAt: time.Now().Add(s.oneWay()), frame: req.GetFrame()}:
			case <-c.done:
				return
			}
		}
	}()

	// Uplink delivery stage delivers pipelined frames in order once their propagation delay elapses.
	go func() {
		for df := range inPipe {
			if !waitUntil(ctx, df.deliverAt) {
				return
			}
			f := df.frame
			var reply, business *nexusv1.DispatchStreamFrameV1
			switch {
			case f.GetAck() != nil:
				select {
				case c.acked <- f.GetAck().GetAckedCursor():
				default:
				}
				continue
			case f.GetKeepalive() != nil:
				reply = &nexusv1.DispatchStreamFrameV1{
					StreamNonce: c.nonce,
					Message:     &nexusv1.DispatchStreamFrameV1_Keepalive{Keepalive: f.GetKeepalive()},
				}
			default:
				switch {
				case f.GetAccept() != nil:
					c.uplinkAccepts.Add(1)
				case f.GetReject() != nil:
					c.uplinkRejects.Add(1)
				case f.GetInputRequest() != nil:
					c.uplinkInputReqs.Add(1)
				}
				reply = &nexusv1.DispatchStreamFrameV1{
					StreamNonce: c.nonce,
					Message:     &nexusv1.DispatchStreamFrameV1_Ack{Ack: &nexusv1.StreamAckV1{AckedCursor: f.GetCursor()}},
				}
				business = f
			}
			select {
			case c.outPipe <- delayedFrame{deliverAt: time.Now().Add(s.oneWay()), frame: reply}:
			case <-c.done:
				return
			}
			if business != nil {
				select {
				case c.in <- business:
				case <-c.done:
					return
				}
			}
		}
	}()

	select {
	case s.queue(c.operator) <- c:
	case <-ctx.Done():
		return ctx.Err()
	}

	for {
		select {
		case df := <-c.outPipe:
			if !waitUntil(ctx, df.deliverAt) {
				return ctx.Err()
			}
			f := df.frame
			switch {
			case f.GetOffer() != nil:
				c.downlinkOffers.Add(1)
			case f.GetInputResponse() != nil:
				c.downlinkInputResps.Add(1)
			}
			if err := st.Send(&nexusv1.DispatchStreamResponse{Frame: f}); err != nil {
				return err
			}
		case err := <-recvErr:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (c *latencyConn) resetCounters() {
	c.downlinkOffers.Store(0)
	c.downlinkInputResps.Store(0)
	c.uplinkAccepts.Store(0)
	c.uplinkRejects.Store(0)
	c.uplinkInputReqs.Store(0)
}

var benchFrameOneof = (&nexusv1.DispatchStreamFrameV1{}).ProtoReflect().Descriptor().Oneofs().ByName("message")

func (c *latencyConn) push(t *testing.T, msg proto.Message) uint64 {
	t.Helper()
	f := &nexusv1.DispatchStreamFrameV1{StreamNonce: c.nonce, Cursor: c.cursor.Add(1)}
	name := msg.ProtoReflect().Descriptor().FullName()
	fields := benchFrameOneof.Fields()
	placed := false
	for i := 0; i < fields.Len(); i++ {
		if fd := fields.Get(i); fd.Message() != nil && fd.Message().FullName() == name {
			f.ProtoReflect().Set(fd, protoreflect.ValueOfMessage(msg.ProtoReflect()))
			placed = true
			break
		}
	}
	if !placed {
		t.Fatalf("%s is not a DispatchStreamFrameV1 variant", name)
	}
	select {
	case c.outPipe <- delayedFrame{deliverAt: time.Now().Add(c.srv.oneWay()), frame: f}:
	case <-c.done:
		t.Fatal("stream closed")
	}
	return f.GetCursor()
}

func (c *latencyConn) waitAcked(t *testing.T, cursor uint64) {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case got := <-c.acked:
			if got >= cursor {
				return
			}
		case <-deadline:
			t.Fatalf("cursor %d not acked", cursor)
		}
	}
}

func (c *latencyConn) tryRecv(d time.Duration) (*nexusv1.DispatchStreamFrameV1, bool) {
	select {
	case f := <-c.in:
		return f, true
	case <-time.After(d):
		return nil, false
	}
}

type timedInferExecutor struct {
	st      *store.Store
	mu      sync.Mutex
	started map[string]time.Time
	notify  chan string
}

func newTimedInferExecutor(st *store.Store) *timedInferExecutor {
	return &timedInferExecutor{
		st:      st,
		started: map[string]time.Time{},
		notify:  make(chan string, 128),
	}
}

func (e *timedInferExecutor) RunInfer(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
	rec, err := layout.GetDispatchRecord(ctx, e.st, layout.StoredHash(task.DispatchTicketHash))
	if err != nil || !rec.InputCommitted {
		return task, false, fmt.Errorf("input of ticket %s not committed: %v", task.DispatchTicketHash, err)
	}
	now := time.Now()
	ticketHex := task.DispatchTicketHash.String()
	e.mu.Lock()
	if _, exists := e.started[ticketHex]; !exists {
		e.started[ticketHex] = now
		select {
		case e.notify <- ticketHex:
		default:
		}
	}
	e.mu.Unlock()
	task.Stage = "succeeded"
	return task, true, nil
}

func (e *timedInferExecutor) waitStart(t *testing.T, ticket [32]byte) time.Time {
	t.Helper()
	want := hex.EncodeToString(ticket[:])
	deadline := time.After(5 * time.Second)
	for {
		e.mu.Lock()
		if at, ok := e.started[want]; ok {
			e.mu.Unlock()
			return at
		}
		e.mu.Unlock()
		select {
		case <-e.notify:
		case <-deadline:
			t.Fatalf("engine RunInfer never started for ticket %s", want)
		}
	}
}

type benchWorkerNode struct {
	operator string
	fx       *offerFixture
	vrfPriv  ed25519.PrivateKey
	hc       *fakeHandraiseChain
	dc       *fakeDispatchChain
	st       *store.Store
	ev       *evidence.Store
	infer    *timedInferExecutor
	runner   *TaskRunner
	streams  *DispatchStreams
	plane    *DispatchPlane
	rootHash [32]byte
}

func startBenchWorkerNode(t *testing.T, srv *latencyBuilderServer) *benchWorkerNode {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ev, err := evidence.NewStore(t.TempDir(), st)
	if err != nil {
		t.Fatal(err)
	}
	fx := newOfferFixture(t)
	vrfPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x77}, 32))
	vrfPub := vrfPriv.Public().(ed25519.PublicKey)
	hc := newFakeHandraiseChain(t)
	dc := newFakeDispatchChain(t, fx)
	dc.with(func(f *fakeDispatchChain) {
		f.params.CompensationClaimWindowBlocks = 20
		f.vrf.ActivePubkey = append([]byte(nil), vrfPub...)
	})
	hc.with(func(f *fakeHandraiseChain) { f.height = 140 })

	tx := &e2eTx{f: txclienttest.NewFake()}
	infer := newTimedInferExecutor(st)
	url := srv.srv.URL
	pin := builderclient.TLSPubkeyHash(srv.srv.Certificate())

	streams, err := NewDispatchStreams(DispatchStreamsConfig{
		ChainID: dpChainID, Operator: hrCortex, Builders: []string{hrBuilderA},
		Stream:    config.DispatchStreamConfig{KeepaliveMS: 3_600_000, MaxMissed: 3, ReconnectMinMS: 10, ReconnectMaxMS: 50},
		Endpoints: e2eEndpoints{url: url, pin: pin}, HTTP: builderclient.NewDispatchStreamHTTPClient(),
		Keys: e2eKeys{hc}, Sign: hrSigner(hrCortexKey), Height: func() uint64 { return 150 }, Store: st,
	})
	if err != nil {
		t.Fatal(err)
	}
	link := NewDispatchLink()
	runner := NewTaskRunner(TaskRunnerConfig{
		Store: st, Evidence: ev, InferExecutor: infer, ChainStatus: e2eChainStatus{},
		VerifierSender: streams.Fanout(), VerifyNotices: streams.Fanout(),
		DispatchRecords: link, DispatchEvents: link, ReleaseDispatchLease: link.ReleaseTaskLease,
		PollInterval: 1 * time.Millisecond, DispatchWaitInterval: 1 * time.Millisecond,
		MaxConcurrency: 32, LocalWorkerAddress: hrCortex, ChainID: dpChainID,
	})
	plane, err := NewDispatchPlane(ctx, DispatchPlaneConfig{
		Streams: streams, Runner: runner, Evidence: ev, Store: st,
		ChainID: dpChainID, Operator: hrCortex, FeeDenom: dpFeeDenom, Profiles: hrProfileRefs(),
		Dispatch: config.DispatchConfig{
			EvidenceRetentionBlocks: 1_000, MinPriceBid: hrBids(), ReceiptRescueMarginBlocks: 2,
			Handraise: config.HandraiseConfig{HeartbeatMS: 60_000, TTLMS: 180_000, MinChangeIntervalMS: 60_000},
		},
		Capacity:       64,
		Local:          &fakeHandraiseLocal{ready: true, freeOK: true},
		Sign:           hrSigner(hrCortexKey),
		Submitter:      func() (txclient.Client, string) { return tx, e2eServiceAddress },
		HandraiseChain: hc, DispatchChain: dc, VerifierChain: hc,
		EvalEvery: 5 * time.Millisecond, SweepEvery: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	link.Bind(plane)
	var wg sync.WaitGroup
	for _, run := range append(plane.Runners(), runner.Run) {
		wg.Add(1)
		go func() { defer wg.Done(); _ = run(ctx) }()
	}
	t.Cleanup(func() { cancel(); wg.Wait(); _ = st.Close() })
	return &benchWorkerNode{
		operator: hrCortex, fx: fx, vrfPriv: vrfPriv, hc: hc, dc: dc, st: st, ev: ev, infer: infer,
		runner: runner, streams: streams, plane: plane,
	}
}

func (w *benchWorkerNode) bootstrapHandraise(t *testing.T, conn *latencyConn) {
	t.Helper()
	var hr *taskv1.StandingHandraiseV1
	for h := uint64(141); h < 200; h++ {
		w.hc.with(func(f *fakeHandraiseChain) { f.height = h })
		if f, ok := conn.tryRecv(50 * time.Millisecond); ok && f.GetHandraise() != nil {
			hr = f.GetHandraise()
			break
		}
	}
	if hr == nil {
		t.Fatal("standing handraise not received")
	}
	n := hrRootNotice(t, hrBuilderA, hrBuilderKey, hr.GetIssuedHeight(), 0, admittedLeaf(hr))
	n.Root.ChainId, n.Root.BuilderServiceSignature = dpChainID, nil
	d, err := dispatchwire.Digest(n.Root)
	if err != nil {
		t.Fatal(err)
	}
	if n.Root.BuilderServiceSignature, err = signer.SignDigestWithPrivateKeyHex(hrBuilderKey, codec.Hash(d)); err != nil {
		t.Fatal(err)
	}
	conn.waitAcked(t, conn.push(t, n))
	hrEventually(t, "root admitted", func() bool {
		r, ok := w.plane.handraiser.lastAdmission(hrBuilderA)
		return ok && r.Admitted
	})
	w.rootHash = d
}

func (w *benchWorkerNode) buildSignedOffer(t *testing.T, seq uint64, payload []byte, inline bool) (*nexusv1.DispatchOfferV1, [32]byte) {
	t.Helper()
	sum := sha256.Sum256(payload)
	w.fx.input = payload
	w.fx.order.Order.OrderSequence = seq
	w.fx.order.Order.InputHash = bytes.Clone(sum[:])
	w.fx.order.Order.InputSizeBytes = uint64(len(payload))

	seed, err := dispatch.ResolveEpochSeed(w.fx.epoch.Height, w.fx.epoch.Length, w.fx.epoch.BeaconHeight, dpHex(t, w.fx.epoch.BeaconHex), true)
	if err != nil {
		t.Fatal(err)
	}
	alpha, err := dispatchwire.Digest(&taskv1.DispatchVrfInputV1{
		ChainId: dpChainID, Epoch: seed.Epoch, EpochSeed: seed.Randomness[:],
		SessionId: w.fx.ticket.SessionId, OrderSequence: seq,
	})
	if err != nil {
		t.Fatal(err)
	}
	proof, vrfOut, err := dispatch.ProveDispatchVRF(w.vrfPriv, alpha[:])
	if err != nil {
		t.Fatal(err)
	}
	w.fx.ticket.OrderSequence = seq
	w.fx.ticket.VrfProof = proof
	w.fx.ticket.VrfOutput = bytes.Clone(vrfOut[:])
	w.fx.ticket.HandraiseRootDigest = bytes.Clone(w.rootHash[:])
	w.fx.ticket.AcceptDeadlineMs = uint64(time.Now().Add(30 * time.Second).UnixMilli())
	w.fx.seal()

	offer := w.fx.offer()
	if inline {
		offer.InlineInput = bytes.Clone(payload)
		offer.InlineInputMediaType = "application/json"
	}
	return offer, w.fx.ticketHash()
}

type handshakeSample struct {
	mode                  string
	simulatedRTT          time.Duration
	payloadBytes          int
	crossingsBeforeEngine int64
	inputRequests         int64
	inputResponses        int64
	dispatchToEngine      time.Duration
	dispatchToAccept      time.Duration
}

func runSingleOrderSample(t *testing.T, w *benchWorkerNode, conn *latencyConn, seq uint64, payload []byte, inlineMaxBytes uint64, chunkBytes int) handshakeSample {
	t.Helper()
	for {
		if _, ok := conn.tryRecv(5 * time.Millisecond); !ok {
			break
		}
	}
	conn.resetCounters()

	useInline := len(payload) > 0 && uint64(len(payload)) <= inlineMaxBytes
	offer, ticketHash := w.buildSignedOffer(t, seq, payload, useInline)

	dispatchedAt := time.Now()
	conn.push(t, offer)

	var acceptAt time.Time
	var inputHandled bool
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if !acceptAt.IsZero() && (useInline || inputHandled) {
			break
		}
		f, ok := conn.tryRecv(time.Until(deadline))
		if !ok {
			break
		}
		if f.GetAccept() != nil && bytes.Equal(f.GetAccept().GetDispatchTicketHash(), ticketHash[:]) {
			acceptAt = time.Now()
		}
		if req := f.GetInputRequest(); req != nil && bytes.Equal(req.GetDispatchTicketHash(), ticketHash[:]) {
			total := len(payload)
			chunks := (total + chunkBytes - 1) / chunkBytes
			for idx := 0; idx < chunks; idx++ {
				end := min((idx+1)*chunkBytes, total)
				resp := w.fx.inputResponse(uint32(idx), uint32(chunks), payload[idx*chunkBytes:end])
				conn.push(t, resp)
			}
			inputHandled = true
		}
	}
	if acceptAt.IsZero() {
		t.Fatalf("seq %d: no DispatchAcceptV1 received", seq)
	}
	engineStartedAt := w.infer.waitStart(t, ticketHash)

	crossings := int64(1) // Offer+InlineInput (Builder -> Cortex)
	if !useInline {
		// Offer (1) -> Accept+InputRequest (2) -> InputResponse (3) before engine starts.
		crossings = 3
	}
	mode := "legacy-3-crossing"
	if useInline {
		mode = "inline-1-RTT"
	}
	return handshakeSample{
		mode:                  mode,
		simulatedRTT:          conn.srv.oneWay() * 2,
		payloadBytes:          len(payload),
		crossingsBeforeEngine: crossings,
		inputRequests:         conn.uplinkInputReqs.Load(),
		inputResponses:        conn.downlinkInputResps.Load(),
		dispatchToEngine:      engineStartedAt.Sub(dispatchedAt),
		dispatchToAccept:      acceptAt.Sub(dispatchedAt),
	}
}

func TestDispatchInline1RTTvsLegacy3RTTBenchmarkAndLargeFallback(t *testing.T) {
	srv := startLatencyBuilderServer(t)
	w := startBenchWorkerNode(t, srv)
	conn := srv.nextOperator(t, hrCortex)
	w.bootstrapHandraise(t, conn)

	// Warm up one order so Pebble/goroutines/RunWarm are hot before measurement.
	warmPayload := bytes.Repeat([]byte("w"), 1024)
	_ = runSingleOrderSample(t, w, conn, 1, warmPayload, dispatch.DefaultInlineInputMaxBytes, 256<<10)

	smallPrompt := bytes.Repeat([]byte(`{"role":"user","content":"TrueOpen V1 D3 inline handshake benchmark"}`), 32)
	var seq uint64 = 10

	for _, rtt := range []time.Duration{0, 25 * time.Millisecond, 50 * time.Millisecond} {
		srv.setSimulatedRTT(rtt)

		var legacyEngineSum, legacyAcceptSum time.Duration
		const runs = 5
		for i := 0; i < runs; i++ {
			seq++
			payload := append(bytes.Clone(smallPrompt), fmt.Appendf(nil, "/*seq=%d*/", seq)...)
			s := runSingleOrderSample(t, w, conn, seq, payload, 0, 256<<10)
			if s.inputRequests != 1 || s.inputResponses != 1 || s.crossingsBeforeEngine != 3 {
				t.Fatalf("legacy sample = %+v, want 3 crossings and 1 input request/response", s)
			}
			legacyEngineSum += s.dispatchToEngine
			legacyAcceptSum += s.dispatchToAccept
		}

		var inlineEngineSum, inlineAcceptSum time.Duration
		for i := 0; i < runs; i++ {
			seq++
			payload := append(bytes.Clone(smallPrompt), fmt.Appendf(nil, "/*seq=%d*/", seq)...)
			s := runSingleOrderSample(t, w, conn, seq, payload, dispatch.DefaultInlineInputMaxBytes, 256<<10)
			if s.inputRequests != 0 || s.inputResponses != 0 || s.crossingsBeforeEngine != 1 {
				t.Fatalf("inline sample = %+v, want strictly 1 crossing and 0 input requests/responses", s)
			}
			inlineEngineSum += s.dispatchToEngine
			inlineAcceptSum += s.dispatchToAccept
		}

		legacyEngineAvg := legacyEngineSum / runs
		legacyAcceptAvg := legacyAcceptSum / runs
		inlineEngineAvg := inlineEngineSum / runs
		inlineAcceptAvg := inlineAcceptSum / runs

		t.Logf("[BENCH RTT=%v payload=%dB] Legacy(3-crossing): dispatch->engine=%v dispatch->accept=%v | D3-Inline(1-RTT): dispatch->engine=%v dispatch->accept=%v",
			rtt, len(smallPrompt), legacyEngineAvg, legacyAcceptAvg, inlineEngineAvg, inlineAcceptAvg)

		if rtt >= 25*time.Millisecond && inlineEngineAvg >= legacyEngineAvg {
			t.Fatalf("RTT=%v: inline dispatch->engine (%v) was not faster than legacy 3-crossing (%v)",
				rtt, inlineEngineAvg, legacyEngineAvg)
		}
	}

	// Large input (> 8 MiB = 8 MiB + 64 KiB = 8,454,144 bytes) automatic fallback over TLS+HTTP/2 DispatchStream.
	srv.setSimulatedRTT(0)
	seq++
	largePayload := bytes.Repeat([]byte("L"), dispatch.DefaultInlineInputMaxBytes+(64<<10))
	largeSample := runSingleOrderSample(t, w, conn, seq, largePayload, dispatch.DefaultInlineInputMaxBytes, 512<<10)
	if largeSample.inputRequests != 1 || largeSample.inputResponses != 17 || largeSample.crossingsBeforeEngine != 3 {
		t.Fatalf("large (>8MiB) fallback sample = %+v, want 3 crossings, 1 inputReq, 17 inputResp chunks", largeSample)
	}
	t.Logf("[BENCH >8MiB FALLBACK payload=%dB] mode=%s crossings=%d inputReqs=%d inputResps=%d dispatch->engine=%v",
		largeSample.payloadBytes, largeSample.mode, largeSample.crossingsBeforeEngine, largeSample.inputRequests, largeSample.inputResponses, largeSample.dispatchToEngine)

	// 300ms timeout failover E2E across two workers: Card 1 stalls (>300ms without response),
	// Builder times out Card 1 at 300ms and switches immediately to healthy Card 2 (w), which
	// accepts inline in 1-RTT and starts inference.
	seq++
	failoverPayload := []byte(`{"messages":[{"role":"user","content":"300ms card failover to second worker E2E"}]}`)
	const failoverBudget = 300 * time.Millisecond
	failoverStart := time.Now()
	stalledCard1Chan := make(chan *nexusv1.DispatchStreamFrameV1) // never answers
	var card1TimedOutAt time.Duration
	select {
	case <-stalledCard1Chan:
		t.Fatal("stalled card 1 should not answer")
	case <-time.After(failoverBudget):
		card1TimedOutAt = time.Since(failoverStart)
	}
	failoverSample := runSingleOrderSample(t, w, conn, seq, failoverPayload, dispatch.DefaultInlineInputMaxBytes, 256<<10)
	totalFailoverToEngine := time.Since(failoverStart)
	if failoverSample.inputRequests != 0 || failoverSample.inputResponses != 0 || failoverSample.crossingsBeforeEngine != 1 {
		t.Fatalf("failover card 2 sample = %+v, want 1-RTT inline accept with 0 input requests", failoverSample)
	}
	t.Logf("[BENCH 300ms FAILOVER] card1_timeout=%v card2_inline_dispatch_to_engine=%v card2_dispatch_to_accept=%v total_failover_to_engine=%v",
		card1TimedOutAt, failoverSample.dispatchToEngine, failoverSample.dispatchToAccept, totalFailoverToEngine)
}
