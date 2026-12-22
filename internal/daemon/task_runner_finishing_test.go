package daemon

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/worker"
)

type finishingFixture struct {
	t      *testing.T
	st     *store.Store
	r      *TaskRunner
	held   *worker.HeldDeliveries
	marks  atomic.Int32
	cancel context.CancelFunc
	done   chan error
}

func finishingEntry(b byte) DispatchInferEntry {
	return DispatchInferEntry{
		TicketHash: layout.StoredHash{b}, TaskHash: layout.StoredHash{0x20, b},
		TaskID: strings.Repeat(fmt.Sprintf("%02x", 0x30+b), 32), SessionID: strings.Repeat("04", 32), OrderSequence: uint64(b),
		ModelID: hrModelAB, ProfileVersion: 1, InputHash: layout.StoredHash{5}, InputSizeBytes: 10,
		BuilderOperator: hrBuilderA, WorkerAddress: hrCortex, BuilderSetID: "7", BuilderSetHash: bytes.Repeat([]byte{0x15}, 32),
		ClaimFromHeight: 159,
	}
}

// newFinishingFixture runs a TaskRunner with one model slot that releases a
// delivered infer's slot; mark answers MarkDispatchLeaseFinishing.
func newFinishingFixture(t *testing.T, exec InferExecutor, mark bool) *finishingFixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &finishingFixture{t: t, st: st, held: worker.NewHeldDeliveries(1 << 20), cancel: cancel, done: make(chan error, 1)}
	f.r = NewTaskRunner(TaskRunnerConfig{Store: st, InferExecutor: exec, MaxConcurrency: 1,
		PollInterval: time.Minute, DispatchWaitInterval: time.Minute,
		HeldDeliveries: f.held,
		MarkDispatchLeaseFinishing: func(context.Context, layout.StoredHash, layout.StoredHash) (bool, error) {
			f.marks.Add(1)
			return mark, nil
		}})
	t.Cleanup(func() {
		cancel()
		select {
		case <-f.done:
		case <-time.After(10 * time.Second):
			t.Error("the runner did not stop")
		}
		_ = st.Close()
	})
	go func() { f.done <- f.r.Run(ctx) }()
	return f
}

func (f *finishingFixture) start(e DispatchInferEntry) {
	f.t.Helper()
	if err := f.r.StartDispatchedInfer(context.Background(), e); err != nil {
		f.t.Fatal(err)
	}
}

func (f *finishingFixture) waitStage(e DispatchInferEntry, want layout.RoleStage) {
	f.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if rec, err := layout.GetInferRecord(context.Background(), f.st, e.TaskHash); err == nil && rec.Stage == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	f.t.Fatalf("task %x never reached stage %s", e.TaskHash[:2], want)
}

func waitSignal(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(10 * time.Second):
		t.Fatalf("%s never happened", what)
	}
}

func heldTestDelivery() worker.DiffusionDelivery {
	return worker.DiffusionDelivery{File: []byte("the delivered image"), MediaType: "image/png", FilePath: [][32]byte{{1}}, OpeningSizeBytes: 64}
}

// With one model slot: order A is delivered while its execution still runs,
// so its slot goes to order B at once; A's re-run after its record runs
// without a slot while B holds it, and its held delivery is dropped when it
// succeeds.
func TestDeliveredInferGivesItsModelSlotBack(t *testing.T) {
	a, b := finishingEntry(1), finishingEntry(2)
	var (
		mu         sync.Mutex
		aRuns      int
		aSlotless  []bool
		bStarted   = make(chan struct{})
		bRelease   = make(chan struct{})
		aDelivered = make(chan struct{})
		aRerun     = make(chan struct{})
		held       *worker.HeldDeliveries
	)
	exec := inferExecutorFunc(func(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
		hooks, ok := inferSlotHooksFrom(ctx)
		if !ok {
			t.Error("an infer execution carries no slot hooks")
			return task, false, builderclient.Retryable(fmt.Errorf("no hooks"))
		}
		switch task.TaskID {
		case a.TaskID:
			mu.Lock()
			aRuns++
			n := aRuns
			aSlotless = append(aSlotless, hooks.withoutSlot)
			mu.Unlock()
			if n == 1 {
				// The generation is done and held; the inline relay accepted it.
				held.Hold(task.TaskID, task.DispatchTicketHash, heldTestDelivery())
				hooks.delivered()
				close(aDelivered)
				// B can only start if A gave its slot back.
				waitSignal(t, bStarted, "order B starting while A's execution still ran")
				return task, false, builderclient.Retryable(fmt.Errorf("%w: %w", errChainStateWaiting, worker.ErrAwaitingDispatchRecord))
			}
			close(aRerun)
			task.Stage = "succeeded"
			return task, false, nil
		case b.TaskID:
			close(bStarted)
			<-bRelease
			task.Stage = "succeeded"
			return task, false, nil
		}
		return task, true, nil
	})
	f := newFinishingFixture(t, exec, true)
	held = f.held
	f.start(a)
	waitSignal(t, aDelivered, "order A delivered")
	f.start(b)
	waitSignal(t, bStarted, "order B started")
	// A's record lands while B holds the only slot: A finishes anyway.
	if err := f.r.RecordDispatchedInfer(context.Background(), a.TaskHash, a.TicketHash, 151, 190); err != nil {
		t.Fatal(err)
	}
	waitSignal(t, aRerun, "order A's re-run without a slot")
	f.waitStage(a, layout.StageSucceeded)
	close(bRelease)
	f.waitStage(b, layout.StageSucceeded)

	mu.Lock()
	defer mu.Unlock()
	if len(aSlotless) != 2 || aSlotless[0] || !aSlotless[1] {
		t.Fatalf("A's attempts ran without a slot = %v, want [false true]", aSlotless)
	}
	if f.marks.Load() != 1 {
		t.Fatalf("lease marked finishing %d times, want 1", f.marks.Load())
	}
	if f.held.Holds(a.TaskID, codec.Hash(a.TicketHash)) {
		t.Fatal("A's held delivery outlived its success")
	}
	if f.r.inferFinishing(codec.Hash(a.TaskHash), a.TaskID, codec.Hash(a.TicketHash)) {
		t.Fatal("A is still finishing after its success")
	}
}

// A delivered order keeps its slot when its delivery is not held (its rest
// may need the step checker) or when the lease cannot be marked finishing
// (the finishing bound is full): the next order waits, as before.
func TestDeliveredInferKeepsItsSlotWithoutAHeldDeliveryOrRoom(t *testing.T) {
	for _, tc := range []struct {
		name      string
		hold      bool
		mark      bool
		wantMarks int32
	}{{"not held", false, true, 0}, {"bound full", true, false, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			a, b := finishingEntry(1), finishingEntry(2)
			bStarted, aDelivered, aRelease := make(chan struct{}), make(chan struct{}), make(chan struct{})
			var held *worker.HeldDeliveries
			exec := inferExecutorFunc(func(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
				hooks, _ := inferSlotHooksFrom(ctx)
				switch task.TaskID {
				case a.TaskID:
					if tc.hold {
						held.Hold(task.TaskID, task.DispatchTicketHash, heldTestDelivery())
					}
					hooks.delivered()
					close(aDelivered)
					<-aRelease
				case b.TaskID:
					close(bStarted)
				}
				task.Stage = "succeeded"
				return task, false, nil
			})
			f := newFinishingFixture(t, exec, tc.mark)
			held = f.held
			f.start(a)
			waitSignal(t, aDelivered, "order A delivered")
			f.start(b)
			select {
			case <-bStarted:
				t.Fatal("order B took the slot A kept")
			case <-time.After(300 * time.Millisecond):
			}
			close(aRelease)
			waitSignal(t, bStarted, "order B after A ended")
			f.waitStage(a, layout.StageSucceeded)
			f.waitStage(b, layout.StageSucceeded)
			if got := f.marks.Load(); got != tc.wantMarks {
				t.Fatalf("mark calls = %d, want %d", got, tc.wantMarks)
			}
		})
	}
}

// Off (no HeldDeliveries or no mark hook), an infer execution carries no slot
// hooks and the executor holds nothing.
func TestReleaseAtDeliveryOffCarriesNoHooks(t *testing.T) {
	a := finishingEntry(1)
	seen := make(chan bool, 1)
	exec := inferExecutorFunc(func(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
		_, ok := inferSlotHooksFrom(ctx)
		seen <- ok
		task.Stage = "succeeded"
		return task, false, nil
	})
	ctx, cancel := context.WithCancel(context.Background())
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	r := NewTaskRunner(TaskRunnerConfig{Store: st, InferExecutor: exec, MaxConcurrency: 1,
		PollInterval: time.Minute, DispatchWaitInterval: time.Minute, HeldDeliveries: worker.NewHeldDeliveries(1 << 20)})
	done := make(chan error, 1)
	go func() { done <- r.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-done
		_ = st.Close()
	})
	if err := r.StartDispatchedInfer(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	select {
	case ok := <-seen:
		if ok {
			t.Fatal("slot hooks without a mark hook")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the infer never ran")
	}
}

// The deadline risk of releasing at delivery: cortexd restarts while order A,
// released at delivery, is in its finishing tail, and order B, admitted on the
// slot A gave back, is generating. The restart loses A's held delivery, yet A
// must not wait for B's slot: its release note survived, so the restarted
// runner runs A without a model slot (the Worker reads A's file back from the
// step checker's store) and A finishes while B still generates.
func TestRestartMidFinishingDoesNotWaitForTheNextOrdersGeneration(t *testing.T) {
	a, b := finishingEntry(1), finishingEntry(2)
	notes := t.TempDir()
	ctx := context.Background()
	st, err := store.Open(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	open := func() *worker.HeldDeliveries {
		h, err := worker.OpenHeldDeliveries(1<<20, notes)
		if err != nil {
			t.Fatal(err)
		}
		return h
	}
	run := func(r *TaskRunner) (stop func()) {
		runCtx, cancel := context.WithCancel(ctx)
		done := make(chan error, 1)
		go func() { done <- r.Run(runCtx) }()
		return func() {
			cancel()
			select {
			case err := <-done:
				if err != nil {
					t.Errorf("runner: %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Error("the runner did not stop")
			}
		}
	}
	var marks atomic.Int32
	// The record's wake (recordWaits) is in memory only, so after a restart a
	// task waiting for its record is picked up by the runner's own passes
	// (DispatchWaitInterval, PollInterval); the test keeps both short.
	cfg := func(held *worker.HeldDeliveries, exec InferExecutor) TaskRunnerConfig {
		return TaskRunnerConfig{Store: st, InferExecutor: exec, MaxConcurrency: 1,
			PollInterval: 50 * time.Millisecond, DispatchWaitInterval: 100 * time.Millisecond, HeldDeliveries: held,
			MarkDispatchLeaseFinishing: func(context.Context, layout.StoredHash, layout.StoredHash) (bool, error) {
				marks.Add(1)
				return true, nil
			}}
	}
	awaitingRecord := builderclient.Retryable(fmt.Errorf("%w: %w", errChainStateWaiting, worker.ErrAwaitingDispatchRecord))

	// The first process: A is generated, held and delivered, so its slot goes
	// to B, which starts a long generation.
	held1 := open()
	aDelivered, bGenerating1 := make(chan struct{}), make(chan struct{})
	var aDeliveredOnce, bGenerating1Once sync.Once
	exec1 := inferExecutorFunc(func(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
		hooks, _ := inferSlotHooksFrom(ctx)
		switch task.TaskID {
		case a.TaskID:
			held1.Hold(task.TaskID, task.DispatchTicketHash, heldTestDelivery())
			hooks.delivered()
			aDeliveredOnce.Do(func() { close(aDelivered) })
			return task, false, awaitingRecord
		case b.TaskID:
			bGenerating1Once.Do(func() { close(bGenerating1) })
			<-ctx.Done() // the process ends in the middle of B's generation
			return task, false, ctx.Err()
		}
		return task, true, nil
	})
	r1 := NewTaskRunner(cfg(held1, exec1))
	stop1 := run(r1)
	if err := r1.StartDispatchedInfer(ctx, a); err != nil {
		t.Fatal(err)
	}
	waitSignal(t, aDelivered, "order A delivered")
	if err := r1.StartDispatchedInfer(ctx, b); err != nil {
		t.Fatal(err)
	}
	waitSignal(t, bGenerating1, "order B generating on the slot A gave back")
	if !held1.Released(a.TaskID, codec.Hash(a.TicketHash)) {
		t.Fatal("A was released without a release note")
	}
	stop1()

	// The restarted process: nothing in memory, B generates again on the only
	// slot, and A's record lands.
	held2 := open()
	if held2.Holds(a.TaskID, codec.Hash(a.TicketHash)) || !held2.Released(a.TaskID, codec.Hash(a.TicketHash)) {
		t.Fatal("after the restart A must be released and not held")
	}
	var (
		mu        sync.Mutex
		aSlotless []bool
		recorded  atomic.Bool
	)
	bGenerating2, bRelease, aSucceeded := make(chan struct{}), make(chan struct{}), make(chan struct{})
	var bOnce, aOnce sync.Once
	exec2 := inferExecutorFunc(func(ctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
		hooks, _ := inferSlotHooksFrom(ctx)
		switch task.TaskID {
		case a.TaskID:
			mu.Lock()
			aSlotless = append(aSlotless, hooks.withoutSlot)
			attempt := len(aSlotless)
			mu.Unlock()
			// What the Worker does: the delivery is not in memory, the file is
			// read back from the step checker's store and checked against the
			// release note. The first read finds the store not up yet: the note
			// stays and the attempt stops as the executor maps it.
			if _, ok := held2.Load(task.TaskID, task.DispatchTicketHash); !ok && attempt == 1 {
				if !held2.Released(task.TaskID, task.DispatchTicketHash) {
					t.Error("the note is gone before the read failed")
				}
				return task, false, builderclient.Retryable(fmt.Errorf("%w: %w", errChainStateWaiting, worker.ErrReleasedDeliveryUnreadable))
			}
			if _, ok := held2.Load(task.TaskID, task.DispatchTicketHash); !ok {
				if _, err := held2.Restore(task.TaskID, task.DispatchTicketHash, heldTestDelivery().File); err != nil {
					t.Errorf("restore A: %v", err)
					return task, false, builderclient.Retryable(err)
				}
			}
			if !recorded.Load() {
				return task, false, awaitingRecord
			}
			hooks.delivered() // the dispatch Builder's confirmation is on record
			aOnce.Do(func() { close(aSucceeded) })
			task.Stage = "succeeded"
			return task, false, nil
		case b.TaskID:
			bOnce.Do(func() { close(bGenerating2) })
			select {
			case <-bRelease:
			case <-ctx.Done():
				return task, false, ctx.Err()
			}
			task.Stage = "succeeded"
			return task, false, nil
		}
		return task, true, nil
	})
	marks.Store(0)
	r2 := NewTaskRunner(cfg(held2, exec2))
	stop2 := run(r2)
	t.Cleanup(stop2)
	waitSignal(t, bGenerating2, "order B generating again after the restart")
	recorded.Store(true)
	if err := r2.RecordDispatchedInfer(ctx, a.TaskHash, a.TicketHash, 151, 190); err != nil {
		t.Fatal(err)
	}
	// B still holds the only model slot: A finishes anyway.
	select {
	case <-aSucceeded:
	case <-time.After(10 * time.Second):
		mu.Lock()
		attempts := append([]bool(nil), aSlotless...)
		mu.Unlock()
		rec, err := layout.GetInferRecord(ctx, st, a.TaskHash)
		t.Fatalf("order A did not finish while B generates: A's attempts without a slot %v, A's record %+v (%v)", attempts, rec, err)
	}
	waitStoreStage(t, st, a, layout.StageSucceeded)
	close(bRelease)
	waitStoreStage(t, st, b, layout.StageSucceeded)

	mu.Lock()
	defer mu.Unlock()
	if len(aSlotless) < 2 {
		t.Fatalf("A ran %d times after the restart, want a failed read and then more", len(aSlotless))
	}
	for i, slotless := range aSlotless {
		if !slotless {
			t.Fatalf("A's attempt %d after the restart took a model slot (attempts %v)", i, aSlotless)
		}
	}
	if marks.Load() != 1 {
		t.Fatalf("A's lease was marked finishing %d times after the restart, want 1", marks.Load())
	}
	if held2.Released(a.TaskID, codec.Hash(a.TicketHash)) || held2.Holds(a.TaskID, codec.Hash(a.TicketHash)) {
		t.Fatal("A's release note or delivery outlived its success")
	}
	if entries, _ := os.ReadDir(notes); len(entries) != 0 {
		t.Fatalf("%d release notes left on disk", len(entries))
	}
}

func waitStoreStage(t *testing.T, st *store.Store, e DispatchInferEntry, want layout.RoleStage) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if rec, err := layout.GetInferRecord(context.Background(), st, e.TaskHash); err == nil && rec.Stage == want {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatalf("task %x never reached stage %s", e.TaskHash[:2], want)
}
