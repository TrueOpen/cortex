package daemon

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/txclient"
)

// changingKeeper is a chain whose view of this node the test changes.
type changingKeeper struct {
	confirmationKeeperReader
	mu    sync.Mutex
	state staticKeeperIdentityReader
	err   error
}

func (k *changingKeeper) set(f func(*staticKeeperIdentityReader)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.state, k.err = readyKeeperIdentityReader(), nil
	f(&k.state)
}

func (k *changingKeeper) fail(err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.err = err
}

func (k *changingKeeper) now() (staticKeeperIdentityReader, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.state, k.err
}

func (k *changingKeeper) CortexNode(context.Context, string) (chainclient.CortexNodeSnapshot, error) {
	s, err := k.now()
	return s.node, err
}

func (k *changingKeeper) ServiceBond(context.Context, string) (chainclient.ServiceBondSnapshot, error) {
	s, err := k.now()
	return s.bond, err
}

func (k *changingKeeper) CurrentServiceKey(context.Context, string, string, uint64) (chainclient.ServiceKeySnapshot, error) {
	s, err := k.now()
	return s.key, err
}

func (k *changingKeeper) ModelSupport(ctx context.Context, node, model string) (chainclient.ModelSupportSnapshot, error) {
	s, err := k.now()
	if err != nil {
		return chainclient.ModelSupportSnapshot{}, err
	}
	return s.ModelSupport(ctx, node, model)
}

// signedAs records which service address each transaction was sent as.
type signedAs struct {
	mu   sync.Mutex
	sent []string
}

func (s *signedAs) client(address string) txclient.Client {
	return submitFunc(func(_ context.Context, req txclient.Request) (txclient.Observation, error) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.sent = append(s.sent, address+" "+string(req.Kind))
		return txclient.Observation{Accepted: true}, nil
	})
}

func (s *signedAs) take() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.sent
	s.sent = nil
	return out
}

type submitFunc func(context.Context, txclient.Request) (txclient.Observation, error)

func (f submitFunc) Submit(ctx context.Context, req txclient.Request) (txclient.Observation, error) {
	return f(ctx, req)
}

// A drawn seat is finished whatever happens to the node's readiness, and new work waits for it;
// only the end of the identity, or another key bound on the chain, stops the signing.
func TestANodeThatIsNotReadyFinishesItsSeats(t *testing.T) {
	keeper := &changingKeeper{confirmationKeeperReader: confirmationKeeperReader{staticKeeperIdentityReader: readyKeeperIdentityReader()}}
	keeper.set(func(*staticKeeperIdentityReader) {})
	rt := buildReadinessRuntime(t, realConfig(), modelservice.NewFakeService(), keeper, nil)
	rt.DeactivateWorkload()
	signed := &signedAs{}
	rt.workloadTxFactory = signed.client

	var mu sync.Mutex
	var last WorkloadReadiness
	starts := 0
	controller := NewReadinessController(ReadinessControllerConfig{
		Interval: time.Millisecond, Check: rt.CheckWorkloadReadiness, Stop: rt.DeactivateWorkload,
		Observe: func(r WorkloadReadiness) { mu.Lock(); last = r; mu.Unlock() },
		Start: func(ctx context.Context, r WorkloadReadiness, started func()) error {
			if err := rt.ActivateWorkload(r.ServiceAddress, r.ServicePubkey); err != nil {
				return err
			}
			mu.Lock()
			starts++
			mu.Unlock()
			started()
			<-ctx.Done()
			return nil
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- controller.Run(ctx) }()
	defer func() { cancel(); <-done }()

	reaches := func(what string, ok func(WorkloadReadiness, string) bool) {
		t.Helper()
		hrEventually(t, what, func() bool {
			mu.Lock()
			defer mu.Unlock()
			_, address := rt.WorkloadSubmitter()
			return ok(last, address)
		})
	}
	op, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{8}, 20))
	if err != nil {
		t.Fatal(err)
	}
	tx := V1VerifyTx{Runtime: rt, WorkloadSerial: &sync.Mutex{}}
	h32 := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	finishSeat := func() error {
		if _, err := tx.SubmitCommit(ctx, nodewire.VerifyCommitV1{SchemaVersion: 1, ChainID: "c", TaskID: bytes.Repeat([]byte{2}, 32),
			VerifyRound: 1, VerifierOperatorAddress: op, ServiceAuthorizationNonce: 3, CommitHash: bytes.Repeat([]byte{3}, 32),
			ExpiryHeight: 9, ServiceSignature: bytes.Repeat([]byte{4}, 64)}, 50); err != nil {
			return err
		}
		_, err := tx.SubmitResult(ctx, nodewire.ResultReceiptV3{SchemaVersion: nodewire.ResultReceiptSchemaVersionV1Panel, ChainID: "c", TaskID: h32(2), VerifyRound: 1, VerifierOperatorAddress: op,
			ServiceAuthorizationNonce: 3, GenerationParamsDigest: h32(5), MetricRoot: h32(0), AggregateProofHash: h32(0), VerifierEvidenceBundleHash: h32(0),
			Salt: h32(9), ExpiryHeight: 60, VerifierValueRoot: h32(10), VerifierEvidenceKeyCommitment: h32(0), BillingCheckVerdict: 1, VerifiedBillingUnits: 420,
			V1PrimaryMetrics: []uint32{0, 1000000}, ServiceSignature: bytes.Repeat([]byte{4}, 64)}, 60)
		return err
	}
	seatFinished := func(why string) {
		t.Helper()
		signed.take()
		if err := finishSeat(); err != nil {
			t.Fatalf("%s: the seat could not be finished: %v", why, err)
		}
		if sent := signed.take(); len(sent) != 2 || !strings.HasPrefix(sent[0], readyServiceAddress) || !strings.HasPrefix(sent[1], readyServiceAddress) {
			t.Fatalf("%s: sent %v, want a commit and a reveal as %s", why, sent, readyServiceAddress)
		}
		if _, err := rt.DispatchSigner()(ctx, [32]byte{1}); err != nil {
			t.Fatalf("%s: a receipt could not be signed: %v", why, err)
		}
	}
	takesNew := func() bool { return rt.HandraiseLocal().WorkloadReady(ctx) }

	reaches("ready", func(r WorkloadReadiness, address string) bool { return r.Ready() && address == readyServiceAddress })
	if !takesNew() {
		t.Fatal("a ready node takes no new work")
	}
	seatFinished("ready")

	expired := func(s *staticKeeperIdentityReader) { s.support.DeclaredSupport, s.support.SupportActive = false, false }
	keeper.set(expired)
	reaches("support expired", func(r WorkloadReadiness, _ string) bool { return !r.ModelSupport.Ready && r.Identity.Ready })
	if takesNew() {
		t.Fatal("a node whose support expired takes new work")
	}
	seatFinished("support expired")

	keeper.fail(errors.New("connection refused"))
	reaches("the chain not readable", func(r WorkloadReadiness, _ string) bool { return !r.Identity.Ready })
	if takesNew() {
		t.Fatal("a node that cannot read the chain takes new work")
	}
	seatFinished("the chain not readable")

	keeper.set(func(s *staticKeeperIdentityReader) { s.bond.Status = "UNBONDING" })
	reaches("unbonding", func(r WorkloadReadiness, _ string) bool { return strings.Contains(r.Identity.Error, "UNBONDING") })
	seatFinished("unbonding")

	keeper.set(func(*staticKeeperIdentityReader) {})
	reaches("ready again", func(r WorkloadReadiness, _ string) bool { return r.Ready() })
	if !takesNew() {
		t.Fatal("a node that is ready again takes no new work")
	}
	mu.Lock()
	if starts != 1 {
		t.Errorf("the workload started %d times, want it to run through", starts)
	}
	mu.Unlock()

	const other = "trueopen1another"
	rotated := func(s *staticKeeperIdentityReader) { s.key.ServiceAddress, s.node.CurrentServiceAddress = other, other }
	keeper.set(rotated)
	reaches("the rotated key", func(_ WorkloadReadiness, address string) bool { return address == other })
	signed.take()
	if err := finishSeat(); err != nil {
		t.Fatal(err)
	}
	for _, sent := range signed.take() {
		if !strings.HasPrefix(sent, other) {
			t.Fatalf("sent %q after the rotation", sent)
		}
	}

	for name, end := range map[string]func(*staticKeeperIdentityReader){
		"revoked":    func(s *staticKeeperIdentityReader) { s.key.Status, s.key.RevokedHeight = "REVOKED", 100 },
		"key status": func(s *staticKeeperIdentityReader) { s.node.Status = "REVOKED" },
		"exited":     func(s *staticKeeperIdentityReader) { s.bond.Status = "EXITED" },
		"tombstoned": func(s *staticKeeperIdentityReader) { s.bond.Status = "TOMBSTONED" },
	} {
		keeper.set(func(*staticKeeperIdentityReader) {})
		reaches("ready before "+name, func(r WorkloadReadiness, address string) bool { return r.Ready() && address == readyServiceAddress })
		keeper.set(end)
		reaches(name, func(r WorkloadReadiness, address string) bool { return r.IdentityEnded != "" && address == "" })
		signed.take()
		if err := finishSeat(); err == nil || len(signed.take()) != 0 {
			t.Fatalf("%s: a transaction was sent (error %v)", name, err)
		}
	}
	keeper.fail(chainclient.ErrNotFound)
	reaches("not registered", func(r WorkloadReadiness, address string) bool { return r.IdentityEnded != "" && address == "" })
}

// A node that restarts while its support is expired has open seats to finish too, and it needs its
// service address to renew the support.
func TestANodeStartsItsWorkloadWithExpiredSupport(t *testing.T) {
	keeper := &changingKeeper{confirmationKeeperReader: confirmationKeeperReader{staticKeeperIdentityReader: readyKeeperIdentityReader()}}
	keeper.set(func(s *staticKeeperIdentityReader) { s.support.DeclaredSupport, s.support.SupportActive = false, false })
	rt := buildReadinessRuntime(t, realConfig(), modelservice.NewFakeService(), keeper, nil)
	r := rt.CheckWorkloadReadiness(context.Background())
	if r.Ready() || !r.CanStart() || rt.HandraiseLocal().WorkloadReady(context.Background()) {
		t.Fatalf("readiness %+v, want a node that can start and is not ready", r)
	}
	if _, address := rt.WorkloadSubmitter(); address != readyServiceAddress {
		t.Fatalf("service address %q, want %s", address, readyServiceAddress)
	}
}

// The node stops being ready while the input of an image order is checked: the accept is not
// signed, the offer is refused and its slot freed.
func TestAnOfferIsNotAcceptedOnceTheNodeIsNotReady(t *testing.T) {
	for name, stop := range map[string]func(*fakeHandraiseLocal){
		"not ready": func(l *fakeHandraiseLocal) { l.ready = false },
		"draining":  func(l *fakeHandraiseLocal) { l.drain = true },
	} {
		h := newOfferInputHarness(t, nil)
		h.offered(t)
		h.local.with(stop)
		h.deliver(t, h.fx.input)
		if rec := h.answered(t); rec.State != layout.DispatchRejected || rec.RejectClass != classNodeIneligible {
			t.Errorf("%s: the offer ends %s (%s), want refused", name, rec.State, rec.RejectClass)
		}
		if h.leaseHeld(t) || len(h.infer.starts()) != 0 {
			t.Errorf("%s: the refused offer keeps its slot or started", name)
		}
	}
}

// A node that stops being ready takes its standing handraise back, and offers again when it is
// ready. Its Builder would otherwise go on offering, and count every refusal against it.
func TestStandingHandraiseIsWithdrawnWhileNotReady(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	x.local.with(func(l *fakeHandraiseLocal) { l.ready = false })
	x.step(1100*time.Millisecond, 102) // past the Builder gap
	hs := x.a.handraises()
	if last := hs[len(hs)-1]; last.GetFreeSlotCount() != 0 || len(last.GetProfiles()) == 0 {
		t.Fatalf("not ready: the last handraise is %v, want no free slot", last)
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.ready = true })
	x.step(time.Second, 102)
	hs = x.a.handraises()
	if last := hs[len(hs)-1]; last.GetFreeSlotCount() == 0 {
		t.Fatalf("ready again: the last handraise is %v, want free slots", last)
	}
}

// Panel rounds that wait while the node is not ready spend no attempt and never end the Builder's
// stream: a full queue drops its oldest round.
func TestPanelRoundsWaitWhileNotReady(t *testing.T) {
	h := newPanelHarness(t)
	ready := false
	h.p.cfg.Ready = func() bool { return ready }
	for round := uint32(2); round < maxPanelPending+3; round++ {
		if err := h.p.OpenVerify(panelOpenVerify(round)); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	h.p.Step(context.Background())
	if len(h.p.pending) != maxPanelPending || len(h.sender.sent) != 0 {
		t.Fatalf("%d rounds wait, %d hand-raises sent; want %d and none", len(h.p.pending), len(h.sender.sent), maxPanelPending)
	}
	task := ""
	for key, open := range h.p.pending {
		if open.attempts != 0 {
			t.Fatalf("round %s spent %d attempts", key, open.attempts)
		}
		task = open.taskID
	}
	if h.p.pending[panelKey(task, 2)] != nil || h.p.pending[panelKey(task, 3)] == nil {
		t.Fatal("the oldest round was kept, or another one dropped")
	}
	ready = true
	h.p.Step(context.Background())
	if len(h.sender.sent) != maxPanelPending {
		t.Fatalf("%d hand-raises once ready, want %d", len(h.sender.sent), maxPanelPending)
	}
}

// A confirmation that does not land holds the seats' transactions for a bounded time only.
func TestSupportConfirmationDoesNotHoldTheSeatsForEver(t *testing.T) {
	var serial sync.Mutex
	entered, end := make(chan struct{}), make(chan struct{})
	tx := serialTx{serial: &serial, hold: 30 * time.Millisecond, tx: submitFunc(func(context.Context, txclient.Request) (txclient.Observation, error) {
		close(entered)
		<-end
		return txclient.Observation{Accepted: true}, nil
	})}
	done := make(chan error, 1)
	go func() { _, err := tx.Submit(context.Background(), txclient.Request{}); done <- err }()
	<-entered
	if serial.TryLock() {
		t.Error("a seat's transaction may be signed while the confirmation is sent")
		serial.Unlock()
	}
	hrEventually(t, "the seats' turn", serial.TryLock)
	close(end)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	serial.Unlock() // still this test's: the confirmation gave its own hold back once only
}
