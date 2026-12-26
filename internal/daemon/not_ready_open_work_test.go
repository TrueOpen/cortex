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
			ServiceAuthorizationNonce: 3, GenerationParamsDigest: h32(5), MetricRoot: h32(6), MetricSummary: nodewire.MetricSummaryV1{FiniteCount: 1}, AggregateProofHash: h32(7),
			VerifierEvidenceBundleHash: h32(8), VerifierEvidenceManifestSizeBytes: 10, Salt: h32(9), ExpiryHeight: 60, VerifierValueRoot: h32(10), MetricLeafCount: 1,
			VerifierEvidenceKeyCommitment: make([]byte, 32), BillingCheckVerdict: 1, VerifiedBillingUnits: 420, ServiceSignature: bytes.Repeat([]byte{4}, 64)}, 60)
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
		"revoked":    func(s *staticKeeperIdentityReader) { s.key.RevokedHeight = 100 },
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
