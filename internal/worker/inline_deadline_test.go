package worker

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
)

// inlineUploadOf runs one inline delivery whose upload moves every step until
// movesFor has passed and is complete after needs. It returns how long the
// upload was allowed to run and why it ended (nil: it completed). It runs on a
// fake clock, so the times are those of the deadlines and not of the machine.
func inlineUploadOf(t *testing.T, movesFor, needs time.Duration) (ran time.Duration, end error) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) { ran, end = inlineUploadInBubble(t, movesFor, needs) })
	return ran, end
}

func inlineUploadInBubble(t *testing.T, movesFor, needs time.Duration) (time.Duration, error) {
	t.Helper()
	shortInlineDeadline(t, 500*time.Millisecond, 10*time.Millisecond)
	dh, rec := inlineHarness(t, bytes.Repeat([]byte{0x5a}, 32<<10), "video/mp4", 7)
	dh.worker.cfg.InlineUploadMax, dh.worker.cfg.InlineUploadStall = 1500*time.Millisecond, 200*time.Millisecond
	lines := &traceLines{}
	dh.worker.cfg.Trace = lines.trace()
	var ran time.Duration
	var end error
	rec.inlineHook = func(ctx context.Context, _ int) error {
		startedAt := time.Now()
		defer func() { ran = time.Since(startedAt) }()
		step := time.NewTicker(20 * time.Millisecond)
		defer step.Stop()
		for time.Since(startedAt) < needs {
			select {
			case <-ctx.Done():
				end = context.Cause(ctx)
				return builderclient.Retryable(ctx.Err())
			case <-step.C:
				if time.Since(startedAt) < movesFor {
					builderclient.UploadProgressFrom(ctx).Note()
				}
			}
		}
		return nil
	}
	startedAt := time.Now()
	res, err := dh.worker.HandleDiffusionAssignment(context.Background(), finalizedTask(), dh.generator)
	if err != nil {
		t.Fatalf("the task failed: %v", err)
	}
	// The receipt is what it is without the inline upload, however long that takes.
	if took := time.Since(startedAt); took > 400*time.Millisecond {
		t.Fatalf("the receipt path took %s beside the upload", took)
	}
	if res.TaskDataReceipt.OutputHash == "" {
		t.Fatal("no receipt")
	}
	dh.worker.inlineDeliveries.Wait()
	if n := len(rec.inlineCalls()); n != 1 {
		t.Fatalf("inline attempts = %d, want 1", n)
	}
	want := map[error]string{nil: "ok", errInlineUploadStalled: "stalled", errInlineUploadMax: "max"}[end]
	if line := lines.one(t, "diffusion_inline_timing"); !strings.Contains(line, `end="`+want+`"`) || !strings.Contains(line, "progress_measured=false") {
		t.Fatalf("want end %s, not measured: %s", want, line)
	}
	return ran, end
}

func TestInlineUploadGoesOnWhileItMoves(t *testing.T) {
	const never = time.Hour
	for _, tc := range []struct {
		name            string
		movesFor, needs time.Duration
		end             error
		from, to        time.Duration
	}{
		{"done in the first period", never, 100 * time.Millisecond, nil, 100 * time.Millisecond, 300 * time.Millisecond},
		{"still moving at the old deadline, done after it", never, 900 * time.Millisecond, nil, 900 * time.Millisecond, 1200 * time.Millisecond},
		{"never moved: ends where it always did", 0, never, errInlineUploadStalled, 400 * time.Millisecond, 800 * time.Millisecond},
		{"a pause in the first period is not held against it", 50 * time.Millisecond, 450 * time.Millisecond, nil, 450 * time.Millisecond, 650 * time.Millisecond},
		{"stopped after the old deadline", 800 * time.Millisecond, never, errInlineUploadStalled, 900 * time.Millisecond, 1300 * time.Millisecond},
		{"moving without end", never, never, errInlineUploadMax, 1400 * time.Millisecond, 1900 * time.Millisecond},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ran, end := inlineUploadOf(t, tc.movesFor, tc.needs)
			if end != tc.end || ran < tc.from || ran > tc.to {
				t.Fatalf("ended after %s with %v, want %v between %s and %s", ran, end, tc.end, tc.from, tc.to)
			}
		})
	}
}

// An api from before this change stops reading 5 to 7 s after it asked, while
// this Worker may still be sending. The Worker does not hear of it: the task,
// its receipt and the number of uploads are those of an upload cut at 5 s.
func TestInlineUploadLongerThanAnOldReaderWaits(t *testing.T) {
	ran, end := inlineUploadOf(t, time.Hour, 1200*time.Millisecond)
	if end != nil || ran < 1200*time.Millisecond {
		t.Fatalf("ended after %s with %v", ran, end)
	}
}

// InlineUploadMax at the first period gives the old fixed deadline back.
func TestInlineUploadMaxCanRestoreTheFixedDeadline(t *testing.T) {
	shortInlineDeadline(t, 300*time.Millisecond, 10*time.Millisecond)
	dh, _ := inlineHarness(t, []byte("x"), "video/mp4", 7)
	dh.worker.cfg.InlineUploadMax = 300 * time.Millisecond
	ctx, cancel := dh.worker.inlineDeadline(context.Background())
	defer cancel()
	startedAt := time.Now()
	for ctx.Err() == nil {
		builderclient.UploadProgressFrom(ctx).Note()
		time.Sleep(5 * time.Millisecond)
	}
	if took := time.Since(startedAt); took < 290*time.Millisecond || took > 500*time.Millisecond {
		t.Fatalf("ended after %s", took)
	}
}
