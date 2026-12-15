package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Round 1 问题 9: a failure of this node itself (signing, reading the chain,
// resolving the holder) is never counted or reported, even at the deadline.
func TestLocalFaultIsNeverCountedOrReported(t *testing.T) {
	f := newFixture(t)
	f.fetch.fail = fmt.Errorf("%w: sign the download request: signer offline", ErrLocalFault)
	f.track()
	for h := uint64(110); h <= 199; h += 9 {
		f.chain.set(func(c *fakeChain) { c.height = h })
		_ = f.engine.Step(context.Background(), f.taskHex)
	}
	if r := f.record(); r.FetchFailures != 0 || len(f.tx.reports) != 0 {
		t.Fatalf("a local fault was counted or reported: %+v %v", r, f.tx.reports)
	}
	if f.engine.Stats().LocalFaults == 0 {
		t.Fatal("local faults are counted for the operator")
	}
}

// blockingFetcher holds every download until its context ends.
type blockingFetcher struct {
	ended atomic.Bool
}

func (b *blockingFetcher) Fetch(ctx context.Context, _ string, _ [32]byte) (Download, error) {
	<-ctx.Done()
	b.ended.Store(true)
	return Download{}, fmt.Errorf("download stalled: %w", ctx.Err())
}

// Round 1 问题 6: a stalled holder cannot hold the attempt past the deadline
// less the report margin: the attempt ends there and the report still goes.
func TestStalledDownloadEndsInTimeToReport(t *testing.T) {
	f := newFixture(t)
	bf := &blockingFetcher{}
	f.fetch = nil
	e, err := New(Config{ChainID: testChain, Operator: f.me, ReportMarginBlocks: 10, PollEvery: 5 * time.Millisecond},
		f.chain, bf, f.compute, fakeIdentity{}, f.tx, NewRecords(f.kv, func(err error) bool { return errors.Is(err, errMemNotFound) }), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.engine = e
	f.track()
	f.chain.set(func(c *fakeChain) { c.height = 180 })
	go func() {
		time.Sleep(50 * time.Millisecond)
		f.chain.set(func(c *fakeChain) { c.height = 190 })
	}()
	done := make(chan error, 1)
	go func() { done <- e.Step(context.Background(), f.taskHex) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a stalled download held the seat past the report margin")
	}
	if !bf.ended.Load() || len(f.tx.reports) != 1 || f.tx.reports[0] != ReasonBuilderUnavailable {
		t.Fatalf("stalled holder: ended=%v reports=%v", bf.ended.Load(), f.tx.reports)
	}
}

func TestAttemptLimit(t *testing.T) {
	for _, c := range []struct{ height, deadline, margin, want uint64 }{
		{110, 200, 15, 185}, {184, 200, 15, 187}, {199, 200, 15, 200}, {110, 0, 15, 0}, {5, 10, 15, 8},
	} {
		if got := attemptLimit(c.height, c.deadline, c.margin); got != c.want {
			t.Fatalf("attemptLimit(%d,%d,%d) = %d, want %d", c.height, c.deadline, c.margin, got, c.want)
		}
	}
}

// countingFetcher records how many downloads run at once.
type countingFetcher struct {
	inner          Fetcher
	now, max       atomic.Int32
	hold           time.Duration
	mu             sync.Mutex
	calledForTasks map[[32]byte]bool
}

func (c *countingFetcher) Fetch(ctx context.Context, holder string, id [32]byte) (Download, error) {
	n := c.now.Add(1)
	for {
		m := c.max.Load()
		if n <= m || c.max.CompareAndSwap(m, n) {
			break
		}
	}
	time.Sleep(c.hold)
	c.now.Add(-1)
	c.mu.Lock()
	c.calledForTasks[id] = true
	c.mu.Unlock()
	return c.inner.Fetch(ctx, holder, id)
}

// Round 1 问题 22, round 2 N2: downloads are bounded by their own slots
// (per holder here), not by the recompute slots.
func TestDownloadsAreBoundedPerHolder(t *testing.T) {
	f := newFixture(t)
	cf := &countingFetcher{inner: f.fetch, hold: 30 * time.Millisecond, calledForTasks: map[[32]byte]bool{}}
	e, err := New(Config{ChainID: testChain, Operator: f.me, MaxConcurrent: 4, MaxDownloadsPerHolder: 1, ReportMarginBlocks: 10},
		f.chain, cf, f.compute, fakeIdentity{}, f.tx, NewRecords(f.kv, func(err error) bool { return errors.Is(err, errMemNotFound) }), nil)
	if err != nil {
		t.Fatal(err)
	}
	var tasks []string
	for i := 0; i < 4; i++ {
		id := sha256.Sum256([]byte(fmt.Sprintf("task %d", i)))
		tasks = append(tasks, hex.EncodeToString(id[:]))
		if err := e.Track(context.Background(), tasks[i], RoleSeat, 101, 0); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for _, task := range tasks {
		wg.Add(1)
		go func(task string) {
			defer wg.Done()
			_ = e.Step(context.Background(), task)
		}(task)
	}
	wg.Wait()
	if len(cf.calledForTasks) != 4 || cf.max.Load() != 1 {
		t.Fatalf("downloads: tasks=%d max at once=%d", len(cf.calledForTasks), cf.max.Load())
	}
}

// Round 2 N1: refusals are counted per transaction kind and cleared by a
// success; the wait doubles up to MaxTxBackoffBlocks and nothing is given up
// before the chain's deadline.
func TestRefusalsArePerKindAndNeverGiveUpBeforeTheDeadline(t *testing.T) {
	f := newFixture(t)
	f.tx.refuseCommits = 5
	f.track()
	sent := func() int { f.tx.mu.Lock(); defer f.tx.mu.Unlock(); return len(f.tx.commits) }
	waits := []uint64{}
	for h := uint64(110); h < 200 && !f.record().CommitConfirmed; h++ {
		f.chain.set(func(c *fakeChain) { c.height = h })
		before := sent()
		f.step()
		if sent() > before && !f.record().CommitConfirmed {
			waits = append(waits, f.record().NextTx[TxCommit]-h)
		}
	}
	if !f.record().CommitConfirmed || sent() != 6 {
		t.Fatalf("five refused commits then one taken: sent=%d %+v", sent(), f.record())
	}
	if want := []uint64{2, 4, 8, 8, 8}; !slices.Equal(waits, want) {
		t.Fatalf("waits %v, want %v (capped at %d)", waits, want, MaxTxBackoffBlocks)
	}
	if len(f.record().Refusals) != 0 {
		t.Fatalf("a success clears its kind: %+v", f.record().Refusals)
	}
	// One refused reveal after many refused commits: retried, then taken.
	f.tx.refuseReveals = 1
	f.openReveals()
	f.step()
	if f.record().RevealConfirmed || f.record().Refusals[TxReveal] != 1 {
		t.Fatalf("first reveal refused: %+v", f.record())
	}
	f.chain.set(func(c *fakeChain) { c.height = f.record().NextTx[TxReveal] })
	f.step()
	if !f.record().RevealConfirmed || len(f.tx.results) != 2 {
		t.Fatalf("the reveal must be re-sent and taken: results=%d %+v", len(f.tx.results), f.record())
	}
}

// Round 1 问题 10: once a reference Verifier reported the evidence invalid,
// it does not download and recompute again on every pass.
func TestReferenceDoesNotRecomputeAfterAnEvidenceReport(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{Reference: true})
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = []string{f.me}
	})
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.compute.err = fmt.Errorf("%w: generation_params not canonical", ErrWorkerEvidenceInvalid)
	for h := uint64(110); h < 130; h += 4 {
		f.chain.set(func(c *fakeChain) { c.height = h })
		f.step()
	}
	if f.compute.calls != 1 || len(f.tx.reports) != 1 {
		t.Fatalf("recomputed after the report: calls=%d reports=%v", f.compute.calls, f.tx.reports)
	}
}

// chainWithCommit serves the seat commit the chain holds.
type chainWithCommit struct {
	*fakeChain
	tx *fakeTx
}

func (c chainWithCommit) SeatCommit(context.Context, [32]byte, string) ([]byte, bool, error) {
	c.tx.mu.Lock()
	defer c.tx.mu.Unlock()
	if c.tx.onChain == nil {
		return nil, false, nil
	}
	return bytes.Clone(c.tx.onChain), true, nil
}

// Round 1 问题 20: a commit sent before a re-upload that lands after it is
// adopted and revealed, never contradicted by a fresh commit; a commit this
// node cannot open stops it from sending.
func TestReopenAdoptsALateLandedCommit(t *testing.T) {
	f := newFixture(t)
	e, err := New(Config{ChainID: testChain, Operator: f.me, ReportMarginBlocks: 10, RevealWarnBlocks: 30},
		chainWithCommit{f.chain, f.tx}, f.fetch, f.compute, fakeIdentity{}, f.tx,
		NewRecords(f.kv, func(err error) bool { return errors.Is(err, errMemNotFound) }), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.engine = e
	f.track()
	f.step()
	first := bytes.Clone(f.tx.onChain)
	if len(f.tx.commits) != 1 {
		t.Fatal("first commit")
	}
	// Re-upload locked at 140; the chain cleared the commit, then the stale
	// copy of it landed again (f.tx.onChain keeps it).
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.MaterialLockedHeight = 140
		c.view.Panel.PrimaryCommitDeadlineHeight = 260
		c.view.Material.LockedHeight = 140
		c.height = 141
	})
	f.step()
	if len(f.tx.commits) != 1 || f.record().CommitHash != hex.EncodeToString(first) || !f.record().CommitConfirmed {
		t.Fatalf("the landed commit must be adopted: commits=%d %+v", len(f.tx.commits), f.record())
	}
	f.openReveals()
	f.step()
	if len(f.tx.results) != 1 {
		t.Fatal("the adopted commit is revealed")
	}

	g := newFixture(t)
	e, err = New(Config{ChainID: testChain, Operator: g.me, ReportMarginBlocks: 10},
		chainWithCommit{g.chain, g.tx}, g.fetch, g.compute, fakeIdentity{}, g.tx,
		NewRecords(g.kv, func(err error) bool { return errors.Is(err, errMemNotFound) }), nil)
	if err != nil {
		t.Fatal(err)
	}
	g.engine = e
	g.tx.onChain = bytes.Repeat([]byte{0xAB}, 32)
	g.track()
	g.step()
	if len(g.tx.commits) != 0 || !g.record().CommitBlocked {
		t.Fatalf("an unknown commit on chain: commits=%d %+v", len(g.tx.commits), g.record())
	}
}

// chainWithSeats lists the in-flight seats.
type chainWithSeats struct {
	*fakeChain
	seats     []SeatRef
	truncated bool
}

func (c chainWithSeats) InFlightSeats(context.Context, string) ([]SeatRef, bool, error) {
	return c.seats, c.truncated, nil
}

// Round 1 问题 12 and 21: the full pass tracks seats the chain names that the
// event stream missed, alarms on a lagging poller and on a low balance.
func TestReconcileFindsMissedSeatsAndAlarms(t *testing.T) {
	f := newFixture(t)
	standing := sha256.Sum256([]byte("standing substitute"))
	chain := chainWithSeats{fakeChain: f.chain, seats: []SeatRef{{TaskID: f.taskHex}, {TaskID: hex.EncodeToString(standing[:]), Standing: true}}, truncated: true}
	low := false
	e, err := New(Config{ChainID: testChain, Operator: f.me, ReportMarginBlocks: 10,
		PollerCursor:         func(context.Context) (uint64, error) { return 50, nil },
		PollerLagAlarmBlocks: 30,
		LowBalance:           func(context.Context) (string, bool, error) { return "1uusdc", low, nil }},
		chain, f.fetch, f.compute, fakeIdentity{}, f.tx, NewRecords(f.kv, func(err error) bool { return errors.Is(err, errMemNotFound) }), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !e.reconcile(context.Background(), 110) || !e.Known(context.Background(), f.taskHex) {
		t.Fatal("a seat the chain names must be tracked")
	}
	low = true
	if e.reconcile(context.Background(), 110) {
		t.Fatal("a known seat is not added twice")
	}
	s := e.Stats()
	// CHAINFIX1 seats_truncated: the listed seats are still tracked, the
	// truncation is counted, and nothing else changes.
	if s.ReconciledSeats != 1 || s.PollerLagAlarms != 2 || s.BalanceAlarms != 1 || s.SeatListTruncated != 2 ||
		!e.Known(context.Background(), hex.EncodeToString(standing[:])) {
		t.Fatalf("stats %+v", s)
	}
}

// Round 1 问题 15: a stopped engine resumes taking events.
func TestResumedEngineTakesEvents(t *testing.T) {
	f := newFixture(t)
	f.engine.Stop()
	f.engine.Resume()
	f.track()
	if !f.engine.Known(context.Background(), f.taskHex) {
		t.Fatal("a resumed engine tracks seats")
	}
}

// multiChain serves several tasks, each with its own view and facts.
type multiChain struct {
	mu     sync.Mutex
	height uint64
	tasks  map[[32]byte]*fixture
}

func (c *multiChain) Height(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}
func (c *multiChain) View(ctx context.Context, id [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	return c.tasks[id].chain.View(ctx, id)
}
func (c *multiChain) Facts(ctx context.Context, id [32]byte) (Facts, error) {
	return c.tasks[id].chain.Facts(ctx, id)
}

// holderFetcher stalls every download from the stalling holder and serves
// the others from their fixtures.
type holderFetcher struct {
	stalling string
	tasks    map[[32]byte]*fixture
	stalled  atomic.Int32
}

func (h *holderFetcher) Fetch(ctx context.Context, holder string, id [32]byte) (Download, error) {
	if holder == h.stalling {
		h.stalled.Add(1)
		<-ctx.Done()
		return Download{}, fmt.Errorf("stalled: %w", ctx.Err())
	}
	return h.tasks[id].fetch.Fetch(ctx, holder, id)
}

// fixtureFor is newFixture for another task id and holder.
func fixtureFor(t *testing.T, name string, holder byte) *fixture {
	t.Helper()
	f := newFixture(t)
	f.taskID = sha256.Sum256([]byte(name))
	f.taskHex = hex.EncodeToString(f.taskID[:])
	f.holder = addr(t, holder)
	plain, err := auditmaterial.Pack(auditmaterial.Bundle{Files: []auditmaterial.File{
		{Name: auditmaterial.InputName, Data: []byte("order input")}, {Name: auditmaterial.OutputName, Data: []byte("delivered file")}}})
	if err != nil {
		t.Fatal(err)
	}
	key, _ := auditmaterial.NewKey()
	env, err := auditmaterial.Seal(testChain, f.taskID, key, plain)
	if err != nil {
		t.Fatal(err)
	}
	f.download = Download{Envelope: env, Key: key}
	sum, fp := sha256.Sum256(env), auditmaterial.Fingerprint(testChain, f.taskID, key)
	f.chain.set(func(c *fakeChain) {
		c.view.TaskId, c.view.Panel.TaskId, c.view.Material.TaskId = f.taskID[:], f.taskID[:], f.taskID[:]
		c.view.Material.BundleHash, c.view.Material.SizeBytes, c.view.Material.KeyFingerprint = sum[:], uint64(len(env)), fp[:]
		c.view.Material.HolderBuilder = f.holder
	})
	f.fetch = &fakeFetcher{serve: map[string]Download{f.holder: f.download}}
	return f
}

// Round 2 N2: a holder that stalls two downloads holds up only its own
// tasks: with one recompute slot, the other tasks still commit, and the
// stalled ones are still reported before their deadline.
func TestStalledHolderDoesNotStarveOtherSeats(t *testing.T) {
	tasks := map[[32]byte]*fixture{}
	var stalledTasks, goodTasks []*fixture
	for i := 0; i < 2; i++ {
		f := fixtureFor(t, fmt.Sprintf("stalled %d", i), 0xBB)
		tasks[f.taskID], stalledTasks = f, append(stalledTasks, f)
	}
	for i := 0; i < 3; i++ {
		f := fixtureFor(t, fmt.Sprintf("good %d", i), 0xB1)
		tasks[f.taskID], goodTasks = f, append(goodTasks, f)
	}
	chain := &multiChain{height: 110, tasks: tasks}
	fetch := &holderFetcher{stalling: addr(t, 0xBB), tasks: tasks}
	tx := &fakeTx{}
	kv := newMemKV()
	e, err := New(Config{ChainID: testChain, Operator: goodTasks[0].me, MaxConcurrent: 1, ReportMarginBlocks: 10, PollEvery: 5 * time.Millisecond},
		chain, fetch, goodTasks[0].compute, fakeIdentity{}, tx, NewRecords(kv, func(err error) bool { return errors.Is(err, errMemNotFound) }), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range tasks {
		if err := e.Track(context.Background(), f.taskHex, RoleSeat, 101, 0); err != nil {
			t.Fatal(err)
		}
	}
	var wg sync.WaitGroup
	for _, f := range stalledTasks {
		wg.Add(1)
		go func(task string) { defer wg.Done(); _ = e.Step(context.Background(), task) }(f.taskHex)
	}
	for fetch.stalled.Load() < 2 {
		time.Sleep(time.Millisecond)
	}
	for _, f := range goodTasks {
		if err := e.Step(context.Background(), f.taskHex); err != nil {
			t.Fatal(err)
		}
	}
	tx.mu.Lock()
	commits := len(tx.commits)
	tx.mu.Unlock()
	if commits != len(goodTasks) {
		t.Fatalf("seats on a healthy holder must commit while another holder stalls: %d commits", commits)
	}
	chain.mu.Lock()
	chain.height = 190 // deadline 200, margin 10: the stalled attempts end
	chain.mu.Unlock()
	wg.Wait()
	tx.mu.Lock()
	defer tx.mu.Unlock()
	if len(tx.reports) != 2 {
		t.Fatalf("the stalled seats must still be reported: %v", tx.reports)
	}
}

// Round 4 (package B nexus N6): after every byte arrived, only a content
// mismatch against the chain is reported at once; a wrong key from the
// holder is retried and reported only near the deadline; a check this node
// cannot make (its own fault) is never reported.
func TestFullyDownloadedMaterialReportsOnlyContentMismatch(t *testing.T) {
	f := newFixture(t)
	otherKey, _ := auditmaterial.NewKey()
	f.fetch.serve[f.holder] = Download{Envelope: f.download.Envelope, Key: otherKey}
	f.track()
	f.step()
	if len(f.tx.reports) != 0 || f.record().LastFailureKind != FailureUnavailable {
		t.Fatalf("a wrong key must not be reported at once: %v %+v", f.tx.reports, f.record())
	}
	f.chain.set(func(c *fakeChain) { c.height = 190 })
	f.step()
	if len(f.tx.reports) != 1 || f.tx.reports[0] != ReasonBuilderUnavailable {
		t.Fatalf("a wrong key is reported near the deadline: %v", f.tx.reports)
	}

	g := newFixture(t)
	g.chain.set(func(c *fakeChain) { c.facts.AcceptedInputHash = nil }) // this node cannot check item 2
	g.track()
	for h := uint64(110); h <= 199; h += 10 {
		g.chain.set(func(c *fakeChain) { c.height = h })
		_ = g.engine.Step(context.Background(), g.taskHex)
	}
	if len(g.tx.reports) != 0 || g.engine.Stats().LocalFaults == 0 {
		t.Fatalf("a check this node cannot make is its own fault: reports=%v", g.tx.reports)
	}
}

// CHAINFIX1 F: a reference verdict never gives a clue; a clue this node would
// give as a seat becomes PASSED with digest_mismatch_confirmed.
func TestReferenceVerdictTurnsAClueIntoAConfirmation(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{Reference: true})
	f.compute.sample.BillingCheckVerdict = 3
	f.compute.sample.DigestClue = DigestClueConfirmed
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = []string{f.me}
	})
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.step()
	if len(f.tx.refs) != 1 || f.tx.refs[0].GetBillingCheckVerdict() != taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_PASSED ||
		f.tx.refs[0].GetDigestMismatchFinding() != taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_CONFIRMED {
		t.Fatalf("reference verdict %+v", f.tx.refs)
	}
	// Three values: confirmed / not confirmed on a text task this node
	// recomputed, unspecified where it could not (a media task).
	for clue, want := range map[uint8]taskv1.DigestMismatchFindingV1{
		DigestClueNone:      taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_UNSPECIFIED,
		DigestClueConfirmed: taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_CONFIRMED,
		DigestClueRefuted:   taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_NOT_CONFIRMED,
	} {
		if got := digestFinding(clue); got != want {
			t.Fatalf("clue %d: %v, want %v", clue, got, want)
		}
	}
}

// A media task the reference Verifier cannot recompute states no finding.
func TestReferenceLeavesTheFindingUnspecifiedOnAMediaTask(t *testing.T) {
	f := newFixture(t) // an image task: the step computer gives no clue
	f.engine = f.newEngine(Config{Reference: true})
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = []string{f.me}
	})
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.step()
	if len(f.tx.refs) != 1 || f.tx.refs[0].GetDigestMismatchFinding() != taskv1.DigestMismatchFindingV1_DIGEST_MISMATCH_FINDING_V1_UNSPECIFIED {
		t.Fatalf("media reference verdict %+v", f.tx.refs)
	}
}

// Round 5 ruling 1: a seat reports input ids that are not input.bin as
// WORKER_EVIDENCE_INVALID; the reference group re-renders and concludes
// HARD_REJECT when it finds the same, PASS when the rendering matches.
func TestInputNotRenderedGoesToTheReferenceGroup(t *testing.T) {
	notRendered := fmt.Errorf("%w (another prompt)", ErrInputNotRendered)
	seat := newFixture(t)
	seat.compute.err = notRendered
	seat.track()
	seat.step()
	if len(seat.tx.reports) != 1 || seat.tx.reports[0] != ReasonWorkerEvidenceInvalid || len(seat.tx.commits) != 0 {
		t.Fatalf("seat: reports=%v commits=%d", seat.tx.reports, len(seat.tx.commits))
	}
	toReference := func(f *fixture) {
		f.engine = f.newEngine(Config{Reference: true})
		f.chain.set(func(c *fakeChain) {
			c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
			c.view.Panel.ReferenceArbDeadlineHeight = 250
			c.view.ReferenceVerifiers = []string{f.me}
		})
		if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
			t.Fatal(err)
		}
	}
	confirm := newFixture(t)
	toReference(confirm)
	confirm.compute.err = notRendered
	confirm.step()
	if len(confirm.tx.refs) != 1 || confirm.tx.refs[0].GetBillingCheckVerdict() != taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_MISMATCH ||
		len(confirm.tx.reports) != 0 {
		t.Fatalf("reference confirms: refs=%+v reports=%v", confirm.tx.refs, confirm.tx.reports)
	}
	clear := newFixture(t)
	toReference(clear)
	clear.step()
	if len(clear.tx.refs) != 1 || clear.tx.refs[0].GetBillingCheckVerdict() != taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_PASSED {
		t.Fatalf("reference does not confirm: %+v", clear.tx.refs)
	}
}

// CHAINFIX1 final: a step-sampled panel with its material locked waits for
// step_seed (drawn from the first proposer beacons from the lock + 2 on):
// nothing is downloaded, committed or reported, whatever the deadlines read,
// and the seat proceeds once the seed is drawn. A reference Verifier waits too.
func TestStepSampledPanelWaitsForItsSeed(t *testing.T) {
	stepJudge := &taskv1.V1JudgeSnapshotV1{StepPassMaxFp_1E6: []uint32{500000, 500000}, StepHardRejectMinFp_1E6: []uint32{1000000, 1000000}}
	f := newFixture(t)
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Judge = stepJudge
		c.view.Panel.StepSeedHeight = 100 // the lock; the seed is not drawn yet
		c.view.Panel.PrimaryCommitDeadlineHeight = 0
	})
	f.track()
	for h := uint64(110); h <= 400; h += 30 {
		f.chain.set(func(c *fakeChain) { c.height = h })
		f.step()
	}
	f.fetch.mu.Lock()
	calls := len(f.fetch.calls)
	f.fetch.mu.Unlock()
	if calls != 0 || len(f.tx.commits) != 0 || len(f.tx.reports) != 0 || f.compute.calls != 0 || f.record().Stage != StageAwaitingSeed {
		t.Fatalf("waiting for the seed: fetches=%d commits=%d reports=%v computes=%d %+v", calls, len(f.tx.commits), f.tx.reports, f.compute.calls, f.record())
	}
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.StepSeed = bytes.Repeat([]byte{5}, 32)
		c.view.Panel.PrimaryCommitDeadlineHeight = 520 // the window runs from the seed block
		c.height = 405
	})
	f.step()
	if len(f.tx.commits) != 1 {
		t.Fatalf("the seat commits once the seed is drawn: %+v", f.record())
	}

	g := newFixture(t)
	g.engine = g.newEngine(Config{Reference: true})
	g.chain.set(func(c *fakeChain) {
		c.view.Panel.Judge = stepJudge
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = []string{g.me}
	})
	if err := g.engine.Track(context.Background(), g.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	g.step()
	if len(g.tx.refs) != 0 || g.compute.calls != 0 {
		t.Fatal("no reference verdict before the seed")
	}
	g.chain.set(func(c *fakeChain) { c.view.Panel.StepSeed = bytes.Repeat([]byte{5}, 32) })
	g.step()
	if len(g.tx.refs) != 1 {
		t.Fatal("the reference verdict follows the seed")
	}

	// A logprob panel never waits for a seed.
	h := newFixture(t)
	if AwaitingStepSeed(h.chain.view) {
		t.Fatal("a logprob panel has no step seed to wait for")
	}
}

// Round 6 (found in the image run): after this node's own failure the task
// is not downloaded and recomputed again on every poll, only after
// LocalRetryBlocks.
func TestLocalFailureIsRetriedOnlyAfterSomeBlocks(t *testing.T) {
	f := newFixture(t)
	f.compute.err = errors.New("model service down")
	f.track()
	for i := 0; i < 5; i++ {
		_ = f.engine.Step(context.Background(), f.taskHex)
	}
	if f.compute.calls != 1 {
		t.Fatalf("recomputed %d times in one block", f.compute.calls)
	}
	f.chain.set(func(c *fakeChain) { c.height = 110 + LocalRetryBlocks })
	_ = f.engine.Step(context.Background(), f.taskHex)
	if f.compute.calls != 2 || len(f.tx.reports) != 0 {
		t.Fatalf("retry after LocalRetryBlocks: calls=%d reports=%v", f.compute.calls, f.tx.reports)
	}
}
