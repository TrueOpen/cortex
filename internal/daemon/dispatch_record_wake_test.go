package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/worker"
)

// recordGatedInfer stands in for the Worker after its output is staged: every
// run only looks at the gate (recorded) and signs when it is open, the way a
// re-entered HandleAssignmentFinalized / HandleDiffusionAssignment does. It
// counts runs and receipts, and stamps when each run started.
type recordGatedInfer struct {
	mu       sync.Mutex
	recorded bool
	paused   bool
	runs     []time.Time
	receipts int
	// onRun, when set, is called at the start of every run with its 1-based
	// number, outside the lock.
	onRun func(n int)
}

func (e *recordGatedInfer) RunInfer(_ context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
	// The gate is read first and the answer is given after onRun, so a test
	// can land the record between the two, as the chain can.
	e.mu.Lock()
	e.runs = append(e.runs, time.Now())
	n, hook, paused, recorded := len(e.runs), e.onRun, e.paused, e.recorded
	e.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	if paused {
		return task, false, builderclient.Retryable(fmt.Errorf("%w: %w", errChainStateWaiting, worker.ErrDeliveryPaused))
	}
	if !recorded {
		return task, false, builderclient.Retryable(fmt.Errorf("%w: %w", errChainStateWaiting, worker.ErrAwaitingDispatchRecord))
	}
	e.mu.Lock()
	e.receipts++
	e.mu.Unlock()
	task.Stage = "succeeded"
	return task, false, nil
}

func (e *recordGatedInfer) open() {
	e.mu.Lock()
	e.recorded, e.paused = true, false
	e.mu.Unlock()
}

func (e *recordGatedInfer) snapshot() (runs []time.Time, receipts int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]time.Time(nil), e.runs...), e.receipts
}

type recordWakeFixture struct {
	t      *testing.T
	st     *store.Store
	r      *TaskRunner
	infer  *recordGatedInfer
	entry  DispatchInferEntry
	cancel context.CancelFunc
	done   chan error
}

// newRecordWakeFixture runs a TaskRunner whose two intervals are far longer
// than the test, so a re-run that happens inside the test can only have come
// from a wake.
func newRecordWakeFixture(t *testing.T, interval time.Duration, prepare ...func(*recordGatedInfer)) *recordWakeFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	infer := &recordGatedInfer{}
	for _, p := range prepare {
		p(infer)
	}
	r := NewTaskRunner(TaskRunnerConfig{Store: st, InferExecutor: infer, MaxConcurrency: 1,
		PollInterval: interval, DispatchWaitInterval: interval})
	f := &recordWakeFixture{t: t, st: st, r: r, infer: infer, cancel: cancel, done: make(chan error, 1),
		entry: DispatchInferEntry{
			TicketHash: layout.StoredHash{1}, TaskHash: layout.StoredHash{2},
			TaskID: strings.Repeat("03", 32), SessionID: strings.Repeat("04", 32), OrderSequence: 1,
			ModelID: hrModelAB, ProfileVersion: 1, InputHash: layout.StoredHash{5}, InputSizeBytes: 10,
			BuilderOperator: hrBuilderA, WorkerAddress: hrCortex, BuilderSetID: "7", BuilderSetHash: bytes.Repeat([]byte{0x15}, 32),
			ClaimFromHeight: 159,
		}}
	t.Cleanup(func() {
		cancel()
		select {
		case <-f.done:
		case <-time.After(10 * time.Second):
			t.Error("the runner did not stop")
		}
		_ = st.Close()
	})
	go func() { f.done <- r.Run(ctx) }()
	if err := r.StartDispatchedInfer(ctx, f.entry); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *recordWakeFixture) waitRuns(n int) []time.Time {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if runs, _ := f.infer.snapshot(); len(runs) >= n {
			return runs
		}
		time.Sleep(time.Millisecond)
	}
	runs, _ := f.infer.snapshot()
	f.t.Fatalf("runs = %d, want at least %d", len(runs), n)
	return nil
}

// waitParked waits until the attempt's wait has been written back: the
// responsibility is no longer executing and is scheduled for later.
func (f *recordWakeFixture) waitParked() {
	f.t.Helper()
	key := codec.Hash(f.entry.TaskHash)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		f.r.mu.Lock()
		task, ok := f.r.infer[key]
		_, tracked := f.r.recordWaits[key]
		f.r.mu.Unlock()
		if ok && tracked && task.RetryAtUnixMilli > time.Now().UnixMilli() && !f.r.executing(responsibilityKey{role: "infer", hash: key}) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	f.t.Fatal("the waiting infer was never parked")
}

func (f *recordWakeFixture) record() {
	f.t.Helper()
	f.infer.open()
	if err := f.r.RecordDispatchedInfer(context.Background(), f.entry.TaskHash, f.entry.TicketHash, 151, 190); err != nil {
		f.t.Fatal(err)
	}
}

func (f *recordWakeFixture) waitStage(want layout.RoleStage) layout.InferRecord {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var rec layout.InferRecord
	for time.Now().Before(deadline) {
		var err error
		if rec, err = layout.GetInferRecord(context.Background(), f.st, f.entry.TaskHash); err == nil && rec.Stage == want {
			return rec
		}
		time.Sleep(time.Millisecond)
	}
	f.t.Fatalf("infer record = %+v, want stage %s", rec, want)
	return rec
}

// The task this change is for: output staged, record not on chain yet. The
// infer parks for DispatchWaitInterval; the record reaching the node re-runs
// it at once, and exactly once.
func TestRecordDispatchedInferWakesTheInferWaitingForIt(t *testing.T) {
	const interval = time.Minute
	f := newRecordWakeFixture(t, interval)
	f.waitRuns(1)
	f.waitParked()
	if _, receipts := f.infer.snapshot(); receipts != 0 {
		t.Fatal("no receipt may be signed before the record")
	}

	recordedAt := time.Now()
	f.record()
	runs := f.waitRuns(2)
	if waited := runs[1].Sub(recordedAt); waited > 5*time.Second {
		t.Fatalf("the waiting infer re-ran %s after its record; the %s interval was not skipped", waited, interval)
	}
	rec := f.waitStage(layout.StageSucceeded)
	if rec.WinnerConfirmHeight != 151 || rec.InferDeadlineHeight != 190 || rec.DeadlineHeight != 190 {
		t.Fatalf("the record's heights must still be merged: %+v", rec)
	}
	if rec.RetryCount != 0 {
		t.Fatalf("waiting for the record spends no retry: %+v", rec)
	}

	// A redelivered record (the sweep, a replayed event) changes nothing: no
	// further run, no second receipt.
	for i := 0; i < 3; i++ {
		if err := f.r.RecordDispatchedInfer(context.Background(), f.entry.TaskHash, f.entry.TicketHash, 151, 190); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if runs, receipts := f.infer.snapshot(); len(runs) != 2 || receipts != 1 {
		t.Fatalf("runs = %d, receipts = %d; want 2 and 1", len(runs), receipts)
	}
	f.r.mu.Lock()
	left := len(f.r.recordWaits)
	f.r.mu.Unlock()
	if left != 0 {
		t.Fatalf("a finished infer leaves no wait behind: %d", left)
	}
}

// Without the record nothing re-runs early: the wake is for the task whose
// record arrived, not a shorter interval for every waiting task.
func TestAWaitingInferIsNotReRunByOtherWakes(t *testing.T) {
	f := newRecordWakeFixture(t, time.Minute)
	f.waitRuns(1)
	f.waitParked()
	// Another task's record, and plain wakes.
	if err := f.r.RecordDispatchedInfer(context.Background(), layout.StoredHash{9}, layout.StoredHash{8}, 151, 190); err != nil {
		t.Fatal(err)
	}
	// This task, another ticket: not this responsibility's record.
	if err := f.r.RecordDispatchedInfer(context.Background(), f.entry.TaskHash, layout.StoredHash{8}, 151, 190); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		f.r.Wake()
		time.Sleep(10 * time.Millisecond)
	}
	if runs, _ := f.infer.snapshot(); len(runs) != 1 {
		t.Fatalf("runs = %d, want 1: the wait interval must hold until this ticket's record arrives", len(runs))
	}
	rec, err := layout.GetInferRecord(context.Background(), f.st, f.entry.TaskHash)
	if err != nil || rec.WinnerConfirmHeight != 0 || rec.RetryAtUnixMilli <= time.Now().UnixMilli() {
		t.Fatalf("infer record = %+v, %v", rec, err)
	}
}

// The record can land while an attempt is between reading the gate and
// reporting that it waits. RecordDispatchedInfer finds nothing parked then, so
// the outcome itself schedules the immediate re-run.
func TestRecordLandingDuringTheAttemptStillReRunsAtOnce(t *testing.T) {
	const interval = time.Minute
	inGate, release := make(chan struct{}), make(chan struct{})
	f := newRecordWakeFixture(t, interval, func(e *recordGatedInfer) {
		e.onRun = func(n int) {
			if n == 1 {
				close(inGate)
				<-release
			}
		}
	})
	<-inGate
	// Attempt 1 has read "not recorded". The record lands now.
	f.record()
	releasedAt := time.Now()
	close(release)
	runs := f.waitRuns(2)
	if waited := runs[1].Sub(releasedAt); waited > 5*time.Second {
		t.Fatalf("the infer re-ran %s after the attempt that missed its record; the %s interval was not skipped", waited, interval)
	}
	f.waitStage(layout.StageSucceeded)
	if runs, receipts := f.infer.snapshot(); len(runs) != 2 || receipts != 1 {
		t.Fatalf("runs = %d, receipts = %d; want 2 and 1", len(runs), receipts)
	}
}

// A REJECTED notice pauses delivery; the chain recording the ticket anyway
// ends the pause, and the paused infer is re-run by the same wake.
func TestRecordDispatchedInferWakesAPausedInfer(t *testing.T) {
	f := newRecordWakeFixture(t, time.Minute, func(e *recordGatedInfer) { e.paused = true })
	f.waitRuns(1)
	f.waitParked()
	f.record()
	f.waitRuns(2)
	f.waitStage(layout.StageSucceeded)
	if runs, receipts := f.infer.snapshot(); len(runs) != 2 || receipts != 1 {
		t.Fatalf("runs = %d, receipts = %d; want 2 and 1", len(runs), receipts)
	}
}

func TestRecordInferRetrySchedulesTheWaitAndTheEarlyReRunOnce(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := NewTaskRunner(TaskRunnerConfig{Store: st, DispatchWaitInterval: time.Second})
	awaiting := builderclient.Retryable(fmt.Errorf("%w: %w", errChainStateWaiting, worker.ErrAwaitingDispatchRecord))
	paused := builderclient.Retryable(fmt.Errorf("%w: %w: notice", errChainStateWaiting, worker.ErrDeliveryPaused))
	now := time.UnixMilli(10_000)
	hash := codec.Hash{1}

	// No record yet: the interval, tracked as a wait.
	task := store.InferTask{TaskID: "t"}
	r.recordInferRetry(&task, awaiting, now, hash)
	if woken, tracked := r.recordWaits[hash]; task.RetryAtUnixMilli != 11_000 || !tracked || woken || task.RetryCount != 0 {
		t.Fatalf("task = %+v, waits = %v", task, r.recordWaits)
	}
	// The record is known to the runner (RecordDispatchedInfer set the height)
	// and the attempt still waited: due at once. The runner is woken when the
	// attempt releases its claim.
	task.WinnerConfirmHeight = 151
	r.recordInferRetry(&task, awaiting, now, hash)
	if task.RetryAtUnixMilli != 10_000 || !r.recordWaits[hash] {
		t.Fatalf("task = %+v, waits = %v", task, r.recordWaits)
	}
	r.infer = map[codec.Hash]store.InferTask{hash: task}
	r.wakeIfRecordArrived(responsibilityKey{role: "verify", hash: hash})
	select {
	case <-r.wakeup:
		t.Fatal("a verify responsibility has no dispatch record to wake for")
	default:
	}
	r.wakeIfRecordArrived(responsibilityKey{role: "infer", hash: hash})
	select {
	case <-r.wakeup:
	default:
		t.Fatal("the early re-run must wake the runner")
	}
	// Only once: the next wait is back on the interval.
	r.recordInferRetry(&task, awaiting, now, hash)
	if task.RetryAtUnixMilli != 11_000 {
		t.Fatalf("a second early re-run would spin: %+v", task)
	}
	task.RetryAtUnixMilli = time.Now().Add(time.Second).UnixMilli()
	r.infer[hash] = task
	r.wakeIfRecordArrived(responsibilityKey{role: "infer", hash: hash})
	select {
	case <-r.wakeup:
		t.Fatal("an infer back on the interval must not wake the runner")
	default:
	}
	// A pause is never re-run from the outcome, whatever the heights say.
	other := codec.Hash{2}
	pausedTask := store.InferTask{TaskID: "p", WinnerConfirmHeight: 151}
	r.recordInferRetry(&pausedTask, paused, now, other)
	if woken, tracked := r.recordWaits[other]; pausedTask.RetryAtUnixMilli != 11_000 || !tracked || woken {
		t.Fatalf("task = %+v, waits = %v", pausedTask, r.recordWaits)
	}
	// A real failure ends the wait.
	r.recordInferRetry(&task, errors.New("boom"), now, hash)
	if _, tracked := r.recordWaits[hash]; tracked || task.RetryCount != 1 {
		t.Fatalf("task = %+v, waits = %v", task, r.recordWaits)
	}
}

func TestTrackRecordWaitIsBounded(t *testing.T) {
	st, err := store.Open(context.Background(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	r := NewTaskRunner(TaskRunnerConfig{Store: st})
	live := codec.Hash{0xff, 0xff}
	r.infer = map[codec.Hash]store.InferTask{live: {TaskID: "live"}}
	r.recordWaits[live] = false
	for i := 0; len(r.recordWaits) < maxTrackedChainWaits; i++ {
		r.recordWaits[codec.Hash{byte(i), byte(i >> 8), 1}] = false
	}
	r.trackRecordWait(codec.Hash{0xaa})
	if _, ok := r.recordWaits[codec.Hash{0xaa}]; !ok || len(r.recordWaits) != 2 {
		t.Fatalf("the waits of responsibilities that are gone are dropped: %d left", len(r.recordWaits))
	}
	if _, ok := r.recordWaits[live]; !ok {
		t.Fatal("a live responsibility keeps its wait")
	}
}
