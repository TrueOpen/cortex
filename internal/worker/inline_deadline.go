package worker

import (
	"context"
	"errors"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
)

const (
	defaultInlineUploadMax   = 9 * time.Second
	defaultInlineUploadStall = 2 * time.Second
	inlineProgressTick       = 100 * time.Millisecond
)

var (
	errInlineUploadStalled = errors.New("the inline upload stopped moving")
	errInlineUploadMax     = errors.New("the inline upload reached its time limit")
)

// inlineDeadline bounds one inline delivery. It has inlineDeliveryTimeout in any
// case, moving or not. From then on it goes on while the upload moves: it ends
// after InlineUploadStall without a move, and at InlineUploadMax at the latest.
// An upload cut off is sent again in full by the receipt path, so one that needs
// another second is worth waiting for.
func (w *Worker) inlineDeadline(parent context.Context) (context.Context, context.CancelFunc) {
	limit, stall := w.cfg.InlineUploadMax, w.cfg.InlineUploadStall
	if limit <= 0 {
		limit = defaultInlineUploadMax
	}
	if stall <= 0 {
		stall = defaultInlineUploadStall
	}
	grace := min(inlineDeliveryTimeout, limit)
	stall = min(stall, grace)
	progress := builderclient.NewUploadProgress()
	ctx, cancel := context.WithCancelCause(builderclient.WithUploadProgress(parent, progress))
	startedAt := time.Now()
	go func() {
		tick := time.NewTicker(min(inlineProgressTick, grace/10+1))
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			idle, elapsed := progress.Idle(), time.Since(startedAt)
			switch {
			case elapsed >= limit:
				cancel(errInlineUploadMax)
			case elapsed >= grace && idle >= stall:
				cancel(errInlineUploadStalled)
			}
		}
	}()
	return ctx, func() { cancel(nil) }
}

// inlineEnd names how an inline delivery ended, for the timing trace: "ok", cut
// off here as "stalled" or at the "max" limit, or "other" (refused, the
// connection broke, nothing was sent).
func inlineEnd(err, cause error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(cause, errInlineUploadStalled):
		return "stalled"
	case errors.Is(cause, errInlineUploadMax):
		return "max"
	default:
		return "other"
	}
}
