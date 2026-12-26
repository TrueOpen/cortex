package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const testChain = "trueopen-localnet-1"

func addr(t testing.TB, b byte) string {
	t.Helper()
	raw := bytes.Repeat([]byte{b}, 20)
	a, err := nodewire.CanonicalOperatorAddressString("trueopen", raw)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// memKV is an in-memory KV; puts records every key written in order.
type memKV struct {
	mu   sync.Mutex
	m    map[string][]byte
	puts []string
}

var errMemNotFound = errors.New("not found")

func newMemKV() *memKV { return &memKV{m: map[string][]byte{}} }

func (k *memKV) GetRaw(_ context.Context, key []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.m[string(key)]
	if !ok {
		return nil, errMemNotFound
	}
	return bytes.Clone(v), nil
}
func (k *memKV) PutRaw(_ context.Context, key, value []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.m[string(key)] = bytes.Clone(value)
	k.puts = append(k.puts, string(key))
	return nil
}
func (k *memKV) DeleteRaw(_ context.Context, key []byte) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.m, string(key))
	return nil
}
func (k *memKV) ScanPrefix(_ context.Context, prefix []byte, fn func(key, value []byte) error) error {
	k.mu.Lock()
	var keys []string
	for key := range k.m {
		if strings.HasPrefix(key, string(prefix)) {
			keys = append(keys, key)
		}
	}
	vals := map[string][]byte{}
	for _, key := range keys {
		vals[key] = bytes.Clone(k.m[key])
	}
	k.mu.Unlock()
	for _, key := range keys {
		if err := fn([]byte(key), vals[key]); err != nil {
			return err
		}
	}
	return nil
}

// fakeChain is a mutable chain view of one task.
type fakeChain struct {
	mu     sync.Mutex
	height uint64
	view   *taskv1.V1AuditMaterialViewV1
	facts  Facts
	// builders are the task's selected Task Builders (none: holder only).
	builders []string
}

func (c *fakeChain) SelectedTaskBuilders(context.Context, [32]byte) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.builders, nil
}

func (c *fakeChain) Height(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}
func (c *fakeChain) View(context.Context, [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.view == nil {
		return nil, ErrTaskNotFound
	}
	return proto.Clone(c.view).(*taskv1.V1AuditMaterialViewV1), nil
}
func (c *fakeChain) Facts(context.Context, [32]byte) (Facts, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.facts, nil
}
func (c *fakeChain) set(fn func(c *fakeChain)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	fn(c)
}

// fakeFetcher serves the envelope from the holders listed in serve.
type fakeFetcher struct {
	mu        sync.Mutex
	serve     map[string]Download
	notHolder map[string]string
	fail      error
	calls     []string
}

func (f *fakeFetcher) Fetch(_ context.Context, holder string, _ [32]byte) (Download, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, holder)
	if h, ok := f.notHolder[holder]; ok {
		return Download{}, &NotHolderError{Asked: holder, Holder: h}
	}
	if f.fail != nil {
		return Download{}, f.fail
	}
	d, ok := f.serve[holder]
	if !ok {
		return Download{}, fmt.Errorf("holder %s unreachable", holder)
	}
	return Download{Envelope: bytes.Clone(d.Envelope), Key: d.Key}, nil
}

type fakeComputer struct {
	sample Sample
	err    error
	calls  int
	// onCompute runs inside Compute (I5: the chain moves during a recompute).
	onCompute func()
}

func (c *fakeComputer) Compute(context.Context, ComputeInput) (Sample, error) {
	c.calls++
	if c.onCompute != nil {
		c.onCompute()
	}
	return c.sample, c.err
}

type fakeIdentity struct{}

func (fakeIdentity) ServiceNonce(context.Context) (uint64, error) { return 7, nil }
func (fakeIdentity) SignDigest(_ context.Context, d codec.Hash) ([]byte, error) {
	return append(bytes.Clone(d[:]), d[:]...), nil
}

// fakeTx records submissions and applies them to the fake chain like the
// keeper would (replay of the same commit taken, a different one refused).
type fakeTx struct {
	mu      sync.Mutex
	kv      *memKV
	commits []nodewire.VerifyCommitV1
	results []nodewire.ResultReceiptV3
	reports []uint32
	refs    []*taskv1.MsgSubmitReferenceVerdict
	// beforeRef runs when a reference verdict reaches the transaction layer
	// (I5: the chain moves while it waits for the signer's lock).
	beforeRef func()
	onChain   []byte
	failNext  error
	onCommit  func()
	saltSeen  bool
	rejectAll string
	// refuseCommits / refuseReveals: the next that many are refused.
	refuseCommits, refuseReveals int
}

func (t *fakeTx) SubmitCommit(_ context.Context, c nodewire.VerifyCommitV1, _ uint64) (TxOutcome, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	// The salt must already be stored when the commit leaves.
	if t.kv != nil {
		raw, _ := t.kv.GetRaw(context.Background(), recordKey(hex.EncodeToString(c.TaskID)))
		t.saltSeen = bytes.Contains(raw, []byte(`"salt":"`)) && bytes.Contains(raw, []byte(hex.EncodeToString(c.CommitHash)))
	}
	if t.onCommit != nil {
		t.onCommit()
	}
	if t.failNext != nil {
		err := t.failNext
		t.failNext = nil
		return TxOutcome{}, err
	}
	t.commits = append(t.commits, c)
	if t.refuseCommits > 0 {
		t.refuseCommits--
		return TxOutcome{Reason: "account sequence mismatch"}, nil
	}
	if t.onChain != nil && !bytes.Equal(t.onChain, c.CommitHash) {
		return TxOutcome{Reason: "conflicting verify commit replay"}, nil
	}
	t.onChain = bytes.Clone(c.CommitHash)
	return TxOutcome{Accepted: true}, nil
}
func (t *fakeTx) SubmitResult(_ context.Context, r nodewire.ResultReceiptV3, _ uint64) (TxOutcome, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.results = append(t.results, r)
	if t.refuseReveals > 0 {
		t.refuseReveals--
		return TxOutcome{Reason: "insufficient fees"}, nil
	}
	return TxOutcome{Accepted: true}, nil
}
func (t *fakeTx) SubmitReport(_ context.Context, _ [32]byte, reason uint32, _ uint64) (TxOutcome, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.reports = append(t.reports, reason)
	return TxOutcome{Accepted: true}, nil
}
func (t *fakeTx) SubmitReferenceVerdict(ctx context.Context, m *taskv1.MsgSubmitReferenceVerdict, _ uint64, open ReferenceStillOpen) (TxOutcome, error) {
	if t.beforeRef != nil {
		t.beforeRef()
	}
	if open != nil {
		if ok, err := open(ctx); err != nil || !ok {
			return TxOutcome{Skipped: true}, err
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.refs = append(t.refs, m)
	return TxOutcome{Accepted: true}, nil
}

type fixture struct {
	t        *testing.T
	me       string
	holder   string
	taskID   [32]byte
	taskHex  string
	chain    *fakeChain
	fetch    *fakeFetcher
	compute  *fakeComputer
	tx       *fakeTx
	kv       *memKV
	engine   *Engine
	download Download
}

// newFixture builds an image task (its output.bin is the receipt file, so the
// checks need no Worker evidence) whose panel is VERIFYING with this node in
// seat 1, the material locked at height 100 and held by holder.
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, me: addr(t, 0xA1), holder: addr(t, 0xB1)}
	f.taskID = sha256.Sum256([]byte("task"))
	f.taskHex = hex.EncodeToString(f.taskID[:])
	input, output := []byte("order input"), []byte("delivered file")
	plain, err := auditmaterial.Pack(auditmaterial.Bundle{Files: []auditmaterial.File{
		{Name: auditmaterial.InputName, Data: input}, {Name: auditmaterial.OutputName, Data: output}}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := auditmaterial.NewKey()
	if err != nil {
		t.Fatal(err)
	}
	env, err := auditmaterial.Seal(testChain, f.taskID, key, plain)
	if err != nil {
		t.Fatal(err)
	}
	f.download = Download{Envelope: env, Key: key}
	sum, fp := sha256.Sum256(env), auditmaterial.Fingerprint(testChain, f.taskID, key)
	inSum, outSum := sha256.Sum256(input), sha256.Sum256(output)
	taskHash := sha256.Sum256([]byte("accepted task hash"))
	f.chain = &fakeChain{height: 110, view: &taskv1.V1AuditMaterialViewV1{TaskId: f.taskID[:], AuditKnown: true, Sampled: true,
		AnchorHeight: 90, MaterialKnown: true,
		Material: &taskv1.MaterialLockState{TaskId: f.taskID[:], BundleHash: sum[:], SizeBytes: uint64(len(env)), LockedHeight: 100,
			KeyFingerprint: fp[:], Phase: taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED, HolderBuilder: f.holder},
		Panel: &taskv1.V1PanelAssignmentState{TaskId: f.taskID[:], Stage: taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_VERIFYING,
			PrimaryVerifiers: []string{addr(t, 1), f.me, addr(t, 3)}, SeatOccupants: []string{addr(t, 1), f.me, addr(t, 3)},
			MaterialLockedHeight: 100, PrimaryCommitDeadlineHeight: 200, VerifyDeadlineHeight: 300}},
		facts: Facts{TaskType: sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, AcceptedTaskHash: taskHash[:], AcceptedInputHash: inSum[:],
			ModelID: bytes.Repeat([]byte{9}, 32), ProfileVersion: 1,
			Receipt: &taskv1.InferReceiptState{TaskId: f.taskID[:], OutputHash: outSum[:], OutputSizeBytes: uint64(len(output)), GeneratedTokenCount: 420}}}
	f.fetch = &fakeFetcher{serve: map[string]Download{f.holder: f.download}}
	f.compute = &fakeComputer{sample: Sample{PrimaryMetrics: []uint32{0, 0}, BillingCheckVerdict: 1, VerifiedBillingUnits: 420,
		MetricRoot: hex.EncodeToString(make([]byte, 32)), AggregateProofHash: hex.EncodeToString(make([]byte, 32)),
		GenerationParamsDigest: hex.EncodeToString(bytes.Repeat([]byte{5}, 32)), AcceptedTaskHash: hex.EncodeToString(taskHash[:])}}
	f.kv = newMemKV()
	f.tx = &fakeTx{kv: f.kv}
	f.engine = f.newEngine(Config{})
	return f
}

func (f *fixture) newEngine(cfg Config) *Engine {
	cfg.ChainID, cfg.Operator = testChain, f.me
	if cfg.FetchRetry == 0 {
		cfg.FetchRetry = 3
	}
	if cfg.ReportAfterBlocks == 0 {
		cfg.ReportAfterBlocks = 4
	}
	if cfg.ReportMarginBlocks == 0 {
		cfg.ReportMarginBlocks = 10
	}
	cfg.RevealWarnBlocks = 30
	e, err := New(cfg, f.chain, f.fetch, f.compute, fakeIdentity{}, f.tx,
		NewRecords(f.kv, func(err error) bool { return errors.Is(err, errMemNotFound) }), nil)
	if err != nil {
		f.t.Fatal(err)
	}
	return e
}

func (f *fixture) track() {
	f.t.Helper()
	if err := f.engine.ObserveEvent(context.Background(), chainclient.KeeperEvent{RawType: EventV1PanelAssigned, TaskID: f.taskHex, Height: 101,
		Attributes: map[string]string{"primary_verifiers": `["` + addr(f.t, 1) + `","` + f.me + `","` + addr(f.t, 3) + `"]`}}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) step() {
	f.t.Helper()
	if err := f.engine.Step(context.Background(), f.taskHex); err != nil {
		f.t.Fatal(err)
	}
}

func (f *fixture) record() Record {
	f.t.Helper()
	r, err := f.engine.records.Get(context.Background(), f.taskHex)
	if err != nil {
		f.t.Fatal(err)
	}
	return r
}

func (f *fixture) openReveals() {
	f.chain.set(func(c *fakeChain) { c.view.Panel.EarlyRevealOpen = true; c.height = 150 })
}

// 第 3 节第 6 条: the seat is found from the chain event alone.
func TestDiscoveryFromChainEventsOnly(t *testing.T) {
	f := newFixture(t)
	other := addr(t, 0xEE)
	ctx := context.Background()
	if err := f.engine.ObserveEvent(ctx, chainclient.KeeperEvent{RawType: EventV1PanelAssigned, TaskID: f.taskHex,
		Attributes: map[string]string{"primary_verifiers": `["` + other + `"]`}}); err != nil {
		t.Fatal(err)
	}
	if f.engine.Known(ctx, f.taskHex) {
		t.Fatal("a panel that does not name this node must not be tracked")
	}
	f.track()
	if r := f.record(); r.Role != RoleSeat || r.Stage != StageAssigned {
		t.Fatalf("record %+v", r)
	}
	// A substitute learns its seat from its activation event, with its own deadline.
	f2 := newFixture(t)
	if err := f2.engine.ObserveEvent(ctx, chainclient.KeeperEvent{RawType: EventV1PanelBackupActivated, TaskID: f2.taskHex, Verifier: f2.me,
		Attributes: map[string]string{"commit_deadline_height": "180"}}); err != nil {
		t.Fatal(err)
	}
	if r := f2.record(); r.BackupDeadline != 180 {
		t.Fatalf("substitute deadline not kept: %+v", r)
	}
	// A reference-only panel is tracked by a reference node only.
	f3 := newFixture(t)
	f3.engine = f3.newEngine(Config{Reference: true})
	if err := f3.engine.ObserveEvent(ctx, chainclient.KeeperEvent{RawType: EventV1PanelAssigned, TaskID: f3.taskHex,
		Attributes: map[string]string{"primary_verifiers": `[]`, "reference_only": "true"}}); err != nil {
		t.Fatal(err)
	}
	if r := f3.record(); r.Role != RoleReference {
		t.Fatalf("reference-only panel not tracked by the reference node: %+v", r)
	}
}

// Happy path: check, compute, salt stored before the commit leaves, reveal
// the stored commit once reveals open.
func TestCommitThenRevealOpensTheStoredCommit(t *testing.T) {
	f := newFixture(t)
	f.track()
	f.step()
	if len(f.tx.commits) != 1 || !f.tx.saltSeen {
		t.Fatalf("commit must be sent once with its salt already stored: commits=%d saltSeen=%v", len(f.tx.commits), f.tx.saltSeen)
	}
	r := f.record()
	if r.Stage != StageCommitted || !r.CommitConfirmed || r.MaterialLockedHeight != 100 {
		t.Fatalf("record %+v", r)
	}
	c := f.tx.commits[0]
	if c.VerifyRound != 1 || c.VerifierOperatorAddress != f.me || c.ExpiryHeight != 300 {
		t.Fatalf("commit %+v", c)
	}
	f.step() // reveals closed: nothing more
	if len(f.tx.commits) != 1 || len(f.tx.results) != 0 {
		t.Fatal("no second commit and no reveal before the reveals open")
	}
	f.openReveals()
	f.step()
	if len(f.tx.results) != 1 {
		t.Fatalf("reveal not sent")
	}
	res := f.tx.results[0]
	if res.SchemaVersion != 4 || res.BillingCheckVerdict != 1 || res.VerifiedBillingUnits != 420 || res.ExpiryHeight != 300 {
		t.Fatalf("receipt %+v", res)
	}
	opened, err := nodewire.ResultCommitmentHash(nodewire.ResultCommitmentV3{ChainID: testChain, TaskID: f.taskID[:],
		TaskHash: f.chain.facts.AcceptedTaskHash, VerifyRound: 1, VerifierOperatorAddress: f.me, VerifierValueRoot: res.VerifierValueRoot, Salt: res.Salt})
	if err != nil || !bytes.Equal(opened[:], c.CommitHash) {
		t.Fatalf("the reveal does not open the commit: %v", err)
	}
	if _, err := nodewire.ResultReceiptSigningDigest(res); err != nil {
		t.Fatalf("schema 4 receipt does not frame: %v", err)
	}
	if f.record().Stage != StageRevealed {
		t.Fatal("not marked revealed")
	}
	f.chain.set(func(c *fakeChain) { c.view.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS })
	f.step()
	if f.record().Stage != StageClosed {
		t.Fatal("concluded audit not closed")
	}
}

// 第 3 节第 7 条 and plan test 2: a restart between commit and reveal reveals
// with the stored salt; a crash after the salt is stored and before the commit
// lands re-sends the same commit (never a second salt).
func TestRestartKeepsTheSaltAndNeverCommitsTwice(t *testing.T) {
	f := newFixture(t)
	f.track()
	f.tx.failNext = errors.New("broadcast lost")
	if err := f.engine.Step(context.Background(), f.taskHex); err == nil {
		t.Fatal("a lost commit must surface")
	}
	first := f.record()
	if first.Salt == "" || first.CommitConfirmed {
		t.Fatalf("salt must be stored before the send: %+v", first)
	}
	// Restart: a new engine on the same store.
	f.engine = f.newEngine(Config{})
	f.step()
	second := f.record()
	if second.Salt != first.Salt || second.CommitHash != first.CommitHash || !second.CommitConfirmed {
		t.Fatalf("restart drew a new salt or did not confirm: %+v", second)
	}
	if f.compute.calls != 1 {
		t.Fatalf("recomputed after the commit was stored: %d", f.compute.calls)
	}
	f.engine = f.newEngine(Config{})
	f.openReveals()
	f.step()
	if len(f.tx.results) != 1 || hex.EncodeToString(f.tx.results[0].Salt) != first.Salt {
		t.Fatal("the reveal after a restart must use the stored salt")
	}
}

// The reveal is refused when the stored sample no longer opens the commit.
func TestRevealsOnlyWhatWasCommitted(t *testing.T) {
	f := newFixture(t)
	f.track()
	f.step()
	r := f.record()
	r.Sample.VerifiedBillingUnits++
	if err := f.engine.records.Put(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	f.openReveals()
	if err := f.engine.Step(context.Background(), f.taskHex); err == nil || !strings.Contains(err.Error(), "do not open") {
		t.Fatalf("tampered sample revealed: %v", err)
	}
	if len(f.tx.results) != 0 {
		t.Fatal("nothing may be revealed")
	}
}

// 第 3 节第 8 条: NOT_HOLDER is a re-route to the chain's holder, never a
// failure; a Builder the chain still names that refuses is a failure.
func TestNotHolderReroutesToTheChainHolder(t *testing.T) {
	f := newFixture(t)
	stale := addr(t, 0xB2)
	f.chain.set(func(c *fakeChain) { c.view.Material.HolderBuilder = stale })
	f.fetch.notHolder = map[string]string{stale: f.holder}
	f.track()
	// The view the step starts from names the stale holder; the chain's
	// holder is the true one by the time the engine re-reads it.
	f.engine.fetch = fetchHook{inner: f.fetch, after: func() { f.chain.set(func(c *fakeChain) { c.view.Material.HolderBuilder = f.holder }) }}
	f.step()
	if len(f.tx.commits) != 1 || f.record().FetchFailures != 0 || len(f.tx.reports) != 0 {
		t.Fatalf("re-route failed: commits=%d failures=%d reports=%v", len(f.tx.commits), f.record().FetchFailures, f.tx.reports)
	}
	if got := f.fetch.calls; len(got) != 2 || got[0] != stale || got[1] != f.holder {
		t.Fatalf("calls %v", got)
	}
	// The chain still names the refusing Builder: counted as a failure.
	g := newFixture(t)
	g.fetch.notHolder = map[string]string{g.holder: addr(t, 0xB3)}
	g.track()
	g.step()
	if g.record().FetchFailures != 1 || len(g.tx.commits) != 0 {
		t.Fatalf("a holder that refuses must count: %+v", g.record())
	}
}

type fetchHook struct {
	inner Fetcher
	after func()
}

func (h fetchHook) Fetch(ctx context.Context, holder string, id [32]byte) (Download, error) {
	d, err := h.inner.Fetch(ctx, holder, id)
	if h.after != nil {
		h.after()
	}
	return d, err
}

// A transport failure is retried, reported once a quarter of the seat's window
// passed without the material (not on the first tries, and not only at the
// deadline: a report that comes too late is a miss charged to the seat), once
// per material; the seat still commits if the material comes back.
func TestTransportFailureReportedAfterAQuarterOfTheWindow(t *testing.T) {
	f := newFixture(t)
	f.fetch.fail = errors.New("connection refused")
	f.track()
	for i := 0; i < 5; i++ { // five tries in one block count once
		f.step()
	}
	if r := f.record(); r.FetchFailures != 1 || len(f.tx.reports) != 0 {
		t.Fatalf("same-height retries: %+v reports=%v", r, f.tx.reports)
	}
	// First failure at 110, deadline 200: a quarter is 22 blocks.
	for h := uint64(111); h <= 131; h += 5 {
		f.chain.set(func(c *fakeChain) { c.height = h })
		f.step()
	}
	if len(f.tx.reports) != 0 {
		t.Fatalf("a transport failure reported too early: %v", f.tx.reports)
	}
	f.chain.set(func(c *fakeChain) { c.height = 132 })
	f.step()
	if len(f.tx.reports) != 1 || f.tx.reports[0] != ReasonBuilderUnavailable {
		t.Fatalf("report %v", f.tx.reports)
	}
	f.chain.set(func(c *fakeChain) { c.height = 191 })
	f.step()
	if len(f.tx.reports) != 1 {
		t.Fatal("reported twice on one material")
	}
	// The material comes back: the seat commits (the chain withdraws the report).
	f.fetch.mu.Lock()
	f.fetch.fail = nil
	f.fetch.mu.Unlock()
	f.chain.set(func(c *fakeChain) { c.height = 192 })
	f.step()
	if len(f.tx.commits) != 1 {
		t.Fatal("a seat that reported must still commit once the material is served")
	}
}

// The deadline is read from the chain on every step: an outage extension
// that moves it delays the last-chance report, a near deadline forces it.
func TestReportMarginFollowsTheChainDeadline(t *testing.T) {
	f := newFixture(t)
	f.fetch.fail = errors.New("timeout")
	f.track()
	f.chain.set(func(c *fakeChain) { c.height = 185 })
	f.step()
	if len(f.tx.reports) != 0 {
		t.Fatal("15 blocks before a 200 deadline with margin 10: not yet")
	}
	f.chain.set(func(c *fakeChain) { c.height = 190; c.view.Panel.PrimaryCommitDeadlineHeight = 400 })
	f.step()
	if len(f.tx.reports) != 0 {
		t.Fatal("the extended deadline must postpone the last-chance report")
	}
	f.chain.set(func(c *fakeChain) { c.height = 391 })
	f.step()
	if len(f.tx.reports) != 1 {
		t.Fatal("inside the margin of the chain's deadline the report must go")
	}
}

// A material that does not match the chain's lock is BUILDER_UNAVAILABLE at
// once (deterministic; the holder re-checks it); a content contradiction is
// WORKER_EVIDENCE_INVALID at once, and no commit follows it.
func TestFailureKindsMapToTheTwoReasons(t *testing.T) {
	f := newFixture(t)
	bad := f.download
	bad.Envelope = append(bytes.Clone(bad.Envelope[:len(bad.Envelope)-1]), bad.Envelope[len(bad.Envelope)-1]^1)
	f.fetch.serve[f.holder] = bad
	f.track()
	f.step()
	if len(f.tx.reports) != 1 || f.tx.reports[0] != ReasonBuilderUnavailable || f.record().LastFailureKind != FailureCorrupt {
		t.Fatalf("hash mismatch must be reported at once: reports=%v %+v", f.tx.reports, f.record())
	}
	for h := uint64(111); h <= 115; h++ {
		f.chain.set(func(c *fakeChain) { c.height = h })
		f.step()
	}
	if len(f.tx.reports) != 1 {
		t.Fatalf("one report per material: %v", f.tx.reports)
	}

	g := newFixture(t)
	g.compute.err = fmt.Errorf("%w: worker values name another token", ErrWorkerEvidenceInvalid)
	g.track()
	g.step()
	if len(g.tx.reports) != 1 || g.tx.reports[0] != ReasonWorkerEvidenceInvalid || len(g.tx.commits) != 0 {
		t.Fatalf("evidence invalid: reports=%v commits=%d", g.tx.reports, len(g.tx.commits))
	}
	g.chain.set(func(c *fakeChain) { c.height = 112 })
	g.step()
	if len(g.tx.reports) != 1 || len(g.tx.commits) != 0 {
		t.Fatal("no second report and no commit after an evidence report")
	}

	// A failure of this node (the model service) is never reported.
	k := newFixture(t)
	k.compute.err = errors.New("model service down")
	k.track()
	for h := uint64(110); h <= 199; h += 10 {
		k.chain.set(func(c *fakeChain) { c.height = h })
		_ = k.engine.Step(context.Background(), k.taskHex)
	}
	if len(k.tx.reports) != 0 {
		t.Fatalf("this node's own failure reported: %v", k.tx.reports)
	}
}

// Package B round 1 问题 2: a corrupt ruling freezes the panel; nothing is
// committed or reported until the re-upload is locked, and then the sample is
// redone on the new material.
func TestFrozenPanelWaitsForTheReupload(t *testing.T) {
	f := newFixture(t)
	f.track()
	f.step()
	if len(f.tx.commits) != 1 {
		t.Fatal("first commit")
	}
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_AWAITING_MATERIAL
		c.view.Panel.MaterialLockedHeight = 0
		c.view.Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD
		c.height = 130
	})
	f.step()
	if len(f.tx.commits) != 1 || len(f.tx.reports) != 0 || f.record().Stage != StageAwaitingMaterial {
		t.Fatalf("frozen panel acted on: %+v", f.record())
	}
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_VERIFYING
		c.view.Panel.MaterialLockedHeight = 140
		c.view.Panel.PrimaryCommitDeadlineHeight = 260
		c.view.Material.Phase = taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_LOCKED
		c.view.Material.LockedHeight = 140
		c.height = 141
	})
	f.tx.onChain = nil // the chain cleared the commits on the old material
	f.step()
	if len(f.tx.commits) != 2 || f.compute.calls != 2 || f.record().MaterialLockedHeight != 140 {
		t.Fatalf("re-upload: commits=%d computes=%d %+v", len(f.tx.commits), f.compute.calls, f.record())
	}
}

// The seat deadline is the substitute window's for an activated substitute,
// bounded by its own activation event.
func TestSeatDeadline(t *testing.T) {
	me := addr(t, 0xA1)
	p := &taskv1.V1PanelAssignmentState{PrimaryVerifiers: []string{addr(t, 1)}, BackupIndependentVerifiers: []string{me},
		PrimaryCommitDeadlineHeight: 200, BackupCommitDeadlineHeight: 290, MaterialLockedHeight: 100}
	if d := SeatDeadline(p, Record{}, me); d != 290 {
		t.Fatalf("backup deadline %d", d)
	}
	if d := SeatDeadline(p, Record{BackupDeadline: 250, BackupDeadlineLock: 100}, me); d != 250 {
		t.Fatalf("event deadline %d", d)
	}
	if d := SeatDeadline(p, Record{BackupDeadline: 250, BackupDeadlineLock: 99}, me); d != 290 {
		t.Fatalf("stale event deadline used: %d", d)
	}
	p.BackupCommitDeadlineHeight = 0 // a re-upload restarts every seat on the primary window
	if d := SeatDeadline(p, Record{}, me); d != 200 {
		t.Fatalf("restarted deadline %d", d)
	}
}

// A node that holds no seat closes; a substitute not yet woken waits.
func TestNoSeatCloses(t *testing.T) {
	f := newFixture(t)
	f.track()
	f.chain.set(func(c *fakeChain) { c.view.Panel.SeatOccupants = []string{addr(t, 1), addr(t, 2), addr(t, 3)} })
	f.step()
	if f.record().Stage != StageClosed || len(f.tx.commits) != 0 {
		t.Fatal("a vacated seat must close")
	}
	g := newFixture(t)
	g.track()
	g.chain.set(func(c *fakeChain) {
		c.view.Panel.SeatOccupants = []string{addr(t, 1), addr(t, 2), addr(t, 3)}
		c.view.Panel.BackupIndependentVerifiers = []string{g.me}
	})
	g.step()
	if g.record().Stage == StageClosed {
		t.Fatal("a substitute not yet woken must wait")
	}
}

// The reference group: a covering reference node submits the verdict; a
// seat node closes when its panel goes to the reference group.
func TestReferenceStage(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{Reference: true})
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.AwaitingReferenceArb = true
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = []string{f.me}
	})
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.step()
	if len(f.tx.refs) != 1 || f.tx.refs[0].GetBillingCheckVerdict() != taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_PASSED ||
		len(f.tx.refs[0].GetStepPrimaryMetricsFp_1E6()) != 2 || len(f.tx.commits) != 0 {
		t.Fatalf("reference verdict %+v", f.tx.refs)
	}
	f.step()
	if len(f.tx.refs) != 1 {
		t.Fatal("reference verdict sent twice")
	}
	g := newFixture(t)
	g.track()
	g.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.ReferenceVerifiers = []string{addr(t, 0x77)}
	})
	g.step()
	if g.record().Stage != StageClosed || len(g.tx.refs) != 0 {
		t.Fatal("a non-reference node must not act for the reference group")
	}
}

// CheckMaterial: each mismatch against the chain is a CheckError of its item.
func TestCheckMaterialItems(t *testing.T) {
	f := newFixture(t)
	lock, facts := f.chain.view.Material, f.chain.facts
	b, err := CheckMaterial(testChain, f.taskID, lock, facts, f.download, 0)
	if err != nil {
		t.Fatalf("honest material refused: %v", err)
	}
	b.Zero()
	item := func(err error) uint32 {
		var c *CheckError
		if !errors.As(err, &c) {
			t.Fatalf("not a check error: %v", err)
		}
		return c.Item
	}
	otherKey, _ := auditmaterial.NewKey()
	var km *KeyMismatchError
	if _, err := CheckMaterial(testChain, f.taskID, lock, facts, Download{Envelope: f.download.Envelope, Key: otherKey}, 0); !errors.As(err, &km) {
		t.Fatalf("a wrong key on an intact envelope is the holder's answer, not a corrupt material: %v", err)
	}
	// Round 4 (package B nexus N6): this node's own max_bundle_bytes never
	// turns an intact material into a check failure.
	if b, err := CheckMaterial(testChain, f.taskID, lock, facts, f.download, 8); err != nil {
		t.Fatalf("a small local limit failed an intact material: %v", err)
	} else {
		b.Zero()
	}
	short := proto.Clone(lock).(*taskv1.MaterialLockState)
	short.SizeBytes--
	if _, err := CheckMaterial(testChain, f.taskID, short, facts, f.download, 0); item(err) != auditmaterial.ItemOuter {
		t.Fatal("size mismatch must fail item 1")
	}
	wrongInput := facts
	wrongInput.AcceptedInputHash = bytes.Repeat([]byte{1}, 32)
	if _, err := CheckMaterial(testChain, f.taskID, lock, wrongInput, f.download, 0); item(err) != auditmaterial.ItemInput {
		t.Fatal("input mismatch must fail item 2")
	}
	wrongOut := facts
	r := proto.Clone(facts.Receipt).(*taskv1.InferReceiptState)
	r.OutputSizeBytes++
	wrongOut.Receipt = r
	if _, err := CheckMaterial(testChain, f.taskID, lock, wrongOut, f.download, 0); item(err) != auditmaterial.ItemOutput {
		t.Fatal("output mismatch must fail item 3")
	}
	// A text task's output.bin is not compared (the token evidence binds it),
	// but its receipt must carry one token and one value commitment (问题 17):
	// a receipt without them is not judged (not the material's fault).
	text := wrongOut
	text.TaskType = sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION
	_, err = CheckMaterial(testChain, f.taskID, lock, text, f.download, 0)
	var c *CheckError
	if err == nil || errors.As(err, &c) || !strings.Contains(err.Error(), "one of each") {
		t.Fatalf("a text receipt without both commitments: %v", err)
	}
}

// LEAD_DECISIONS 第 3 条: a reference Verifier concludes HARD_REJECT only on
// evidence provably forged by the Worker's signed commitments; any other
// contradiction is only reported, and a seat never concludes.
func TestReferenceHardRejectsOnlyForgedEvidence(t *testing.T) {
	toReference := func(f *fixture) {
		f.engine = f.newEngine(Config{Reference: true})
		f.chain.set(func(c *fakeChain) {
			c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
			c.view.Panel.AwaitingReferenceArb = true
			c.view.Panel.ReferenceArbDeadlineHeight = 250
			c.view.Panel.Judge = &taskv1.V1JudgeSnapshotV1{StepPassMaxFp_1E6: []uint32{1, 1}, StepHardRejectMinFp_1E6: []uint32{2, 2}}
			c.view.Panel.StepSeed = bytes.Repeat([]byte{5}, 32) // drawn (CHAINFIX1 final)
			c.view.ReferenceVerifiers = []string{f.me}
		})
		if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
			t.Fatal(err)
		}
	}
	f := newFixture(t)
	toReference(f)
	f.compute.err = fmt.Errorf("%w: Worker value at position 3 names token 7, the committed token is 8", ErrWorkerEvidenceForged)
	f.step()
	if len(f.tx.refs) != 1 || len(f.tx.reports) != 0 {
		t.Fatalf("forged evidence: refs=%d reports=%v", len(f.tx.refs), f.tx.reports)
	}
	r := f.tx.refs[0]
	if r.GetBillingCheckVerdict() != taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_MISMATCH || r.GetVerifiedBillingUnits() != 0 ||
		len(r.GetStepPrimaryMetricsFp_1E6()) != 2 || r.GetStepPrimaryMetricsFp_1E6()[0] != StepSlotReject {
		t.Fatalf("hard reject verdict %+v", r)
	}
	g := newFixture(t)
	toReference(g)
	g.compute.err = fmt.Errorf("%w: generation_params not canonical", ErrWorkerEvidenceInvalid)
	g.step()
	if len(g.tx.refs) != 0 || len(g.tx.reports) != 1 || g.tx.reports[0] != ReasonWorkerEvidenceInvalid {
		t.Fatalf("unprovable contradiction: refs=%d reports=%v", len(g.tx.refs), g.tx.reports)
	}
	h := newFixture(t)
	h.compute.err = fmt.Errorf("%w: forged", ErrWorkerEvidenceForged)
	h.track()
	h.step()
	if len(h.tx.refs) != 0 || len(h.tx.commits) != 0 || len(h.tx.reports) != 1 || h.tx.reports[0] != ReasonWorkerEvidenceInvalid {
		t.Fatalf("a seat reports forged evidence, never concludes: %+v %v", h.tx.refs, h.tx.reports)
	}
	if !errors.Is(ErrWorkerEvidenceForged, ErrWorkerEvidenceInvalid) {
		t.Fatal("forged evidence is evidence invalid")
	}
}

func TestStoppedEngineTakesNoEvents(t *testing.T) {
	f := newFixture(t)
	f.engine.Stop()
	f.track()
	if f.engine.Known(context.Background(), f.taskHex) {
		t.Fatal("a stopped engine must not track seats")
	}
}
