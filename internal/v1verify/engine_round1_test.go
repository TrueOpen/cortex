package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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

// Round 1 问题 22: downloads hold one of MaxConcurrent slots.
func TestDownloadsAreBoundedByMaxConcurrent(t *testing.T) {
	f := newFixture(t)
	cf := &countingFetcher{inner: f.fetch, hold: 30 * time.Millisecond, calledForTasks: map[[32]byte]bool{}}
	e, err := New(Config{ChainID: testChain, Operator: f.me, MaxConcurrent: 1, ReportMarginBlocks: 10},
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

// Round 1 问题 10: a refused transaction is retried after a doubling wait
// and given up after MaxTxRefusals; nothing is sent while waiting.
func TestRefusedTransactionsBackOffThenStop(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{MaxTxRefusals: 3})
	f.tx.onChain = bytes.Repeat([]byte{0xCC}, 32) // the chain refuses every commit of ours
	f.track()
	sent := func() int { f.tx.mu.Lock(); defer f.tx.mu.Unlock(); return len(f.tx.commits) }
	f.step() // height 110: refused, wait 2 blocks
	if sent() != 1 || f.record().NextTxHeight != 112 {
		t.Fatalf("first refusal: sent=%d %+v", sent(), f.record())
	}
	f.chain.set(func(c *fakeChain) { c.height = 111 })
	f.step()
	if sent() != 1 {
		t.Fatal("a refused commit was re-sent before its wait ended")
	}
	f.chain.set(func(c *fakeChain) { c.height = 112 })
	f.step() // refused again: wait 4 blocks
	if sent() != 2 || f.record().NextTxHeight != 116 {
		t.Fatalf("second refusal: sent=%d %+v", sent(), f.record())
	}
	f.chain.set(func(c *fakeChain) { c.height = 116 })
	f.step() // third refusal: permanent
	if sent() != 3 || !f.record().TxGivenUp {
		t.Fatalf("third refusal: sent=%d %+v", sent(), f.record())
	}
	for h := uint64(117); h < 200; h += 20 {
		f.chain.set(func(c *fakeChain) { c.height = h })
		f.step()
	}
	if sent() != 3 {
		t.Fatal("a permanently refused commit is not sent again")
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
	if len(g.tx.commits) != 0 || !g.record().TxGivenUp {
		t.Fatalf("an unknown commit on chain: commits=%d %+v", len(g.tx.commits), g.record())
	}
}

// chainWithSeats lists the in-flight seats.
type chainWithSeats struct {
	*fakeChain
	seats []SeatRef
}

func (c chainWithSeats) InFlightSeats(context.Context, string) ([]SeatRef, error) {
	return c.seats, nil
}

// Round 1 问题 12 and 21: the full pass tracks seats the chain names that the
// event stream missed, alarms on a lagging poller and on a low balance.
func TestReconcileFindsMissedSeatsAndAlarms(t *testing.T) {
	f := newFixture(t)
	chain := chainWithSeats{fakeChain: f.chain, seats: []SeatRef{{TaskID: f.taskHex}}}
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
	if s.ReconciledSeats != 1 || s.PollerLagAlarms != 2 || s.BalanceAlarms != 1 {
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
