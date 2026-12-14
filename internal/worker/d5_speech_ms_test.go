package worker

import (
	"context"
	"errors"
	"testing"
)

// D5 round 3 (new 2): under the V1 protocol a speech receipt's generated_token_count is the
// measured duration in milliseconds; off V1 it stays W; V1 without a measurement fails.
func TestD5SpeechReceiptCountsMillisecondsUnderV1(t *testing.T) {
	speech := diffusionTestGeneration()
	speech.TaskType = 8 // TASK_TYPE_SPEECH_GENERATION
	wav := append([]byte("RIFF"), make([]byte, 64)...)
	for _, tc := range []struct {
		name     string
		v1       func(context.Context, string) (bool, error)
		measured uint64
		want     uint64
		wantErr  bool
	}{
		{name: "no_v1_reader_keeps_W", v1: nil, measured: 30_000, want: 420},
		{name: "v1_off_keeps_W", v1: func(context.Context, string) (bool, error) { return false, nil }, measured: 30_000, want: 420},
		{name: "v1_on_counts_ms", v1: func(_ context.Context, taskID string) (bool, error) {
			// The reader is asked about this task (its frozen parameters), not the chain at large.
			if taskID != finalizedTask().TaskID {
				return false, errors.New("asked about another task " + taskID)
			}
			return true, nil
		}, measured: 30_000, want: 30_000},
		{name: "v1_on_without_measurement_fails", v1: func(context.Context, string) (bool, error) { return true, nil }, measured: 0, wantErr: true},
		{name: "v1_read_error_is_retryable", v1: func(context.Context, string) (bool, error) { return false, errors.New("rpc down") }, measured: 30_000, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDiffusionHarnessFor(t, speech, wav, "audio/wav")
			h.generator.delivery.MeasuredAudioDurationMS = tc.measured
			h.worker.cfg.V1SpeechReceiptMilliseconds = tc.v1
			result, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("want an error, got receipt %d", result.TaskDataReceipt.GeneratedTokenCount)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := result.TaskDataReceipt.GeneratedTokenCount; got != tc.want {
				t.Fatalf("generated_token_count = %d, want %d", got, tc.want)
			}
		})
	}
	// An image order is never re-counted, V1 or not.
	h := newDiffusionHarness(t)
	h.worker.cfg.V1SpeechReceiptMilliseconds = func(context.Context, string) (bool, error) { return true, nil }
	h.generator.delivery.MeasuredAudioDurationMS = 30_000
	result, err := h.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), h.generator)
	if err != nil || result.TaskDataReceipt.GeneratedTokenCount != 420 {
		t.Fatalf("image receipt under V1: %d %v", result.TaskDataReceipt.GeneratedTokenCount, err)
	}
}
