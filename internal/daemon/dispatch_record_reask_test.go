package daemon

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// manualTimers replaces the Dispatcher's afterFunc: scheduled functions run
// only when the test fires them.
type manualTimers struct {
	mu    sync.Mutex
	due   []func()
	waits []time.Duration
}

func (m *manualTimers) afterFunc(after time.Duration, f func()) func() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.due = append(m.due, f)
	m.waits = append(m.waits, after)
	return func() bool { return true }
}

func (m *manualTimers) pending() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.due)
}

// fire runs the functions due now; the ones they schedule wait for the next fire.
func (m *manualTimers) fire() {
	m.mu.Lock()
	due := m.due
	m.due = nil
	m.mu.Unlock()
	for _, f := range due {
		f()
	}
}

func (x *dispatchHarness) reasking() int {
	x.d.mu.Lock()
	defer x.d.mu.Unlock()
	return len(x.d.reasking)
}

func recordedNoticeFor(t *testing.T, x *dispatchHarness) error {
	t.Helper()
	return x.d.HandleRecordResult(context.Background(), hrBuilderA, dpNotice(t, x, taskv1.DispatchRecordStatusV1_DISPATCH_RECORD_STATUS_V1_RECORDED))
}

// 2026-12-21: a RECORDED notice the Worker's node does not show yet is asked
// again within ~150 ms, at the same committed height, instead of at the next
// height (one block later). The record applied is the chain's, as before.
func TestRecordNoticeIsReaskedBeforeTheNextHeight(t *testing.T) {
	x := newDispatchHarness(t, 2, nil)
	rec := x.committed(t)
	timers := &manualTimers{}
	x.d.afterFunc = timers.afterFunc

	if err := recordedNoticeFor(t, x); err != nil {
		t.Fatal(err)
	}
	if got := x.record(t); got.State != layout.DispatchAccepted {
		t.Fatalf("state = %s: a notice alone never records (W6)", got.State)
	}
	if timers.pending() != 1 || timers.waits[0] != recordReaskDelays[0] {
		t.Fatalf("re-asks scheduled = %d (waits %v), want one after %v", timers.pending(), timers.waits, recordReaskDelays[0])
	}
	// A redelivered notice does not schedule a second series.
	if err := recordedNoticeFor(t, x); err != nil {
		t.Fatal(err)
	}
	if timers.pending() != 1 {
		t.Fatalf("a repeated notice scheduled %d re-asks", timers.pending())
	}

	timers.fire() // still NotFound: asks again later
	if got := x.record(t); got.State != layout.DispatchAccepted || timers.pending() != 1 {
		t.Fatalf("state %s, %d re-asks pending after a NotFound", got.State, timers.pending())
	}

	// The node now shows the record, at the same committed height.
	x.chainRecords(t, x.fx.ticketHash(), hrCortex, 120, 150)
	timers.fire()
	got := x.record(t)
	if got.State != layout.DispatchRecorded || got.RecordedHeight != 120 || got.InferDeadlineHeight != 150 || got.WinnerTicketHash != rec.TicketHash {
		t.Fatalf("record = %+v", got)
	}
	if r := x.infer.recorded(); len(r) != 1 || r[0].inferDeadline != 150 || r[0].ticket != rec.TicketHash {
		t.Fatalf("infer record = %+v", r)
	}
	if timers.pending() != 0 || x.reasking() != 0 {
		t.Fatalf("%d re-asks pending, %d tickets marked after the record applied", timers.pending(), x.reasking())
	}
}

// A record the chain never shows changes nothing: the re-asks stop after
// their window and the sweep goes on as before.
func TestRecordReaskStopsAfterItsWindowAndChangesNothing(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	x.committed(t)
	timers := &manualTimers{}
	x.d.afterFunc = timers.afterFunc
	if err := recordedNoticeFor(t, x); err != nil {
		t.Fatal(err)
	}
	var before int
	x.chain.with(func(f *fakeDispatchChain) { before = f.recordQueries })
	for i := 0; i < len(recordReaskDelays)+2 && timers.pending() > 0; i++ {
		timers.fire()
	}
	var asked int
	x.chain.with(func(f *fakeDispatchChain) { asked = f.recordQueries - before })
	if asked != len(recordReaskDelays) {
		t.Fatalf("%d re-asks, want %d", asked, len(recordReaskDelays))
	}
	if timers.pending() != 0 || x.reasking() != 0 {
		t.Fatal("the re-asks must stop after their window")
	}
	if got := x.record(t); got.State != layout.DispatchAccepted {
		t.Fatalf("state = %s; nothing may change without the chain record", got.State)
	}
	// The sweep still confirms at a later height.
	x.chainRecords(t, x.fx.ticketHash(), hrCortex, 120, 150)
	x.chain.with(func(f *fakeDispatchChain) { f.height++ })
	if err := x.d.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	if got := x.record(t); got.State != layout.DispatchRecorded {
		t.Fatalf("state = %s after the sweep", got.State)
	}
}

// A re-ask that finds another ticket recorded pauses this one, as the
// notice-driven check does; it never records it.
func TestRecordReaskOfAnotherWinnerPausesThisTicket(t *testing.T) {
	x := newDispatchHarness(t, 2, nil)
	x.committed(t)
	timers := &manualTimers{}
	x.d.afterFunc = timers.afterFunc
	if err := recordedNoticeFor(t, x); err != nil {
		t.Fatal(err)
	}
	var other [32]byte
	other[0] = 0x42
	x.chainRecords(t, other, hrCortex, 120, 150)
	timers.fire()
	if got := x.record(t); got.State != layout.DispatchPendingClaim {
		t.Fatalf("state = %s, want a paused ticket", got.State)
	}
	if len(x.infer.recorded()) != 0 {
		t.Fatal("a ticket another one won must not be recorded")
	}
	if timers.pending() != 0 {
		t.Fatal("nothing is left to ask")
	}
}

// The committed dispatch_recorded event path schedules the same re-asks when
// the query trails the event.
func TestRecordedEventReasksWhenTheQueryTrails(t *testing.T) {
	ctx := context.Background()
	x := newDispatchHarness(t, 2, nil)
	x.committed(t)
	timers := &manualTimers{}
	x.d.afterFunc = timers.afterFunc
	if err := x.d.ObserveDispatchRecorded(ctx, x.fact(120, 150)); err == nil {
		t.Fatal("a query that trails the event is retryable")
	}
	if timers.pending() != 1 {
		t.Fatalf("%d re-asks scheduled, want 1", timers.pending())
	}
	x.chainRecords(t, x.fx.ticketHash(), hrCortex, 120, 150)
	timers.fire()
	if got := x.record(t); got.State != layout.DispatchRecorded || got.InferDeadlineHeight != 150 {
		t.Fatalf("record = %+v", got)
	}
}
