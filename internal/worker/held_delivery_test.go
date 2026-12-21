package worker

import (
	"bytes"
	"context"
	"errors"
	"sync/atomic"
	"testing"

	"github.com/TrueOpen/cortex/internal/codec"
)

func heldTestDelivery(size int) DiffusionDelivery {
	return DiffusionDelivery{File: bytes.Repeat([]byte{0x42}, size), MediaType: "image/png",
		FilePath: [][32]byte{{1}, {2}}, OpeningSizeBytes: 64}
}

// The bound is in bytes; a delivery that does not fit is not held; a new
// ticket replaces the task's old delivery; Drop and Retain give the bytes
// back; the held copy does not alias the caller's buffer.
func TestHeldDeliveriesBoundAndLifecycle(t *testing.T) {
	one := heldDeliverySize(heldTestDelivery(1000))
	h := NewHeldDeliveries(2 * one)
	t1, t2 := codec.Hash{1}, codec.Hash{2}

	d := heldTestDelivery(1000)
	if !h.Hold("a", t1, d) || !h.Hold("b", t1, heldTestDelivery(1000)) {
		t.Fatal("two deliveries within the bound were not held")
	}
	if h.Hold("c", t1, heldTestDelivery(1000)) {
		t.Fatal("a delivery over the bound was held")
	}
	if !h.Hold("a", t1, d) {
		t.Fatal("holding the same ticket again must report held")
	}
	d.File[0] = 0x00
	got, ok := h.Load("a", t1)
	if !ok || got.File[0] != 0x42 {
		t.Fatal("the held delivery aliases the caller's buffer")
	}
	if _, ok := h.Load("a", t2); ok {
		t.Fatal("a delivery was loaded under another ticket")
	}
	// A new round of the task replaces the old delivery.
	if !h.Hold("a", t2, heldTestDelivery(1000)) || h.Holds("a", t1) || !h.Holds("a", t2) {
		t.Fatal("a new ticket did not replace the task's delivery")
	}
	h.Drop("b")
	if !h.Hold("c", t1, heldTestDelivery(1000)) {
		t.Fatal("Drop did not give the bytes back")
	}
	if n := h.Retain(func(taskID string, _ codec.Hash) bool { return taskID == "c" }); n != 1 {
		t.Fatalf("Retain dropped %d, want 1", n)
	}
	count, used, limit := h.Usage()
	if count != 1 || used != one || limit != 2*one {
		t.Fatalf("usage = %d, %d, %d", count, used, limit)
	}
	var nilHeld *HeldDeliveries
	if nilHeld.Hold("x", t1, d) || nilHeld.Holds("x", t1) {
		t.Fatal("a nil HeldDeliveries holds something")
	}
	nilHeld.Drop("x")
	if NewHeldDeliveries(0).Hold("x", t1, d) {
		t.Fatal("a zero bound held a delivery")
	}
}

// The attempt that waits for the record holds the delivery; the re-entry
// after the record uses it and never asks the step checker again.
func TestHeldDeliveryReentryDoesNotAskTheStepChecker(t *testing.T) {
	h := newDiffusionHarness(t)
	gate := &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
	h.worker.cfg.Dispatch = gate
	h.worker.cfg.HeldDeliveries = NewHeldDeliveries(1 << 20)
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
		t.Fatalf("first attempt: %v", err)
	}
	if !h.worker.cfg.HeldDeliveries.Holds(finalizedTask().TaskID, h.worker.cfg.DispatchTicketHash) {
		t.Fatal("the generated delivery is not held")
	}
	gate.mu.Lock()
	gate.state = DeliveryState{RecordedHeight: 300, InferDeadlineHeight: 360}
	gate.mu.Unlock()
	// The re-entry runs without a model slot: it must find the delivery.
	h.worker.cfg.RequireHeldDelivery = true
	res, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if err != nil {
		t.Fatalf("re-entry: %v", err)
	}
	if n := len(h.generator.tasks); n != 1 {
		t.Fatalf("the step checker was asked %d times, want 1", n)
	}
	if res.TaskDataReceipt.ExpiryHeight != 360 || len(h.taskData.uploads) == 0 {
		t.Fatalf("receipt expiry %d, uploads %d", res.TaskDataReceipt.ExpiryHeight, len(h.taskData.uploads))
	}
}

// An attempt without a model slot that finds no held delivery stops before
// the step checker.
func TestRequireHeldDeliveryNeverCallsTheStepChecker(t *testing.T) {
	h := newDiffusionHarness(t)
	h.worker.cfg.HeldDeliveries = NewHeldDeliveries(1 << 20)
	h.worker.cfg.RequireHeldDelivery = true
	_, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if !errors.Is(err, ErrHeldDeliveryGone) {
		t.Fatalf("err = %v, want ErrHeldDeliveryGone", err)
	}
	if n := len(h.generator.tasks); n != 0 {
		t.Fatalf("the step checker was asked %d times", n)
	}
	// The same without HeldDeliveries at all.
	h.worker.cfg.HeldDeliveries = nil
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); !errors.Is(err, ErrHeldDeliveryGone) {
		t.Fatalf("err = %v, want ErrHeldDeliveryGone", err)
	}
	if n := len(h.generator.tasks); n != 0 {
		t.Fatalf("the step checker was asked %d times", n)
	}
}

// Without the inline relay, the order is delivered once the dispatch Builder
// confirmed the upload; a group that reaches its floor without the dispatch
// Builder does not count as delivered.
func TestOnDeliveredFollowsTheDispatchBuilderUpload(t *testing.T) {
	h := newDiffusionHarness(t)
	var delivered atomic.Int32
	h.worker.cfg.OnDelivered = func() { delivered.Add(1) }
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); err != nil {
		t.Fatal(err)
	}
	if delivered.Load() == 0 {
		t.Fatal("a confirmed upload to the dispatch Builder was not reported")
	}

	h = newDiffusionHarness(t)
	delivered.Store(0)
	h.worker.cfg.OnDelivered = func() { delivered.Add(1) }
	h.taskData.failing[h.builders[1].Endpoint] = errors.New("dispatch Builder down")
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); err != nil {
		t.Fatalf("two of three Builders confirmed, the floor is reached: %v", err)
	}
	if delivered.Load() != 0 {
		t.Fatal("the order was reported delivered while the dispatch Builder refused the upload")
	}
}

// With the inline relay, the order is delivered when the relay accepts it,
// before the record; a refused relay reports nothing.
func TestOnDeliveredFollowsTheInlineRelay(t *testing.T) {
	file := bytes.Repeat([]byte{0x61}, 2048)
	for _, tc := range []struct {
		name   string
		relay  error
		expect int32
	}{{"accepted", nil, 1}, {"refused", errors.New("HTTP 401 invalid worker inline media service signature"), 0}} {
		t.Run(tc.name, func(t *testing.T) {
			dh, rec := inlineHarness(t, file, "image/png", 5)
			rec.inlineErr = tc.relay
			dh.worker.cfg.Dispatch = &toggleDispatchGate{state: DeliveryState{InferDeadlineHeight: 0}}
			dh.worker.cfg.HeldDeliveries = NewHeldDeliveries(1 << 20)
			var delivered atomic.Int32
			dh.worker.cfg.OnDelivered = func() {
				if !dh.worker.cfg.HeldDeliveries.Holds(finalizedTask().TaskID, dh.worker.cfg.DispatchTicketHash) {
					t.Error("delivered reported before the delivery was held")
				}
				delivered.Add(1)
			}
			if _, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator); !errors.Is(err, ErrAwaitingDispatchRecord) {
				t.Fatalf("first attempt: %v", err)
			}
			dh.worker.inlineDeliveries.Wait()
			if got := delivered.Load(); got != tc.expect {
				t.Fatalf("delivered reported %d times, want %d", got, tc.expect)
			}
		})
	}
}
