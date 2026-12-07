package worker

import (
	"context"
	"testing"
)

// The generator is told the infer deadline as recorded only once the
// dispatch record is known; before that the task's own bound is passed but
// not marked recorded, so it does not cut a generation short.
func TestDiffusionGeneratorGetsTheRecordedDeadline(t *testing.T) {
	h := newDiffusionHarness(t)
	h.worker.cfg.Dispatch = &diffusionGate{}
	_, _ = h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if n := len(h.generator.tasks); n != 1 || h.generator.tasks[0].InferDeadlineRecorded {
		t.Fatalf("before the record: %+v", h.generator.tasks)
	}

	h = newDiffusionHarness(t)
	h.worker.cfg.Dispatch = &diffusionGate{state: DeliveryState{RecordedHeight: 300, InferDeadlineHeight: 360}}
	if _, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator); err != nil {
		t.Fatal(err)
	}
	if got := h.generator.tasks[0]; !got.InferDeadlineRecorded || got.InferDeadlineHeight != 360 {
		t.Fatalf("recorded: deadline %d recorded %v", got.InferDeadlineHeight, got.InferDeadlineRecorded)
	}
}
