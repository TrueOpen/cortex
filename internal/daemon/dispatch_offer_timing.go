package daemon

import (
	"context"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/store/layout"
)

// offerTiming is the stage timing of one HandleOffer, logged as one INFO line
// "dispatch offer timing" once the Handler returns (2026-12-21: the time from
// an offer to the input read or the accept was 0.1-0.9 s on testnet whenever
// the read-ahead set was not used, and nothing said why).
//
// Fields: path is warm (answered at the held read-ahead height), local (a
// reject of an order above this node's own limits, decided from the held set)
// or cold (evaluated at the committed height); cold_reason says why the held
// set was not used: no_warm_set, warm_set_lagging, warm_read_failed,
// warm_check1_failed (a drop there) or warm_not_accept (a reject there, decided
// again). Stages, in ms: warm_eval, committed_height, prefetch (the concurrent
// chain reads of one evaluation; the reads the held set answers cost nothing),
// service_key, prechecks, eval (all of the evaluation), lock_wait (the work
// lock), persist (the W1 offer write), lease, sync_wal (before the offer-stage
// input read is sent), answer (signing and queuing the reject or accept, or the
// input read request). outcome is accept, reject, drop, input_check, resume or
// error; left_ms is the time left to the accept deadline at the end.
type offerTiming struct {
	start time.Time

	mu      sync.Mutex
	order   []string
	ms      map[string]time.Duration
	path    string
	why     string
	outcome string
}

type offerTimingKey struct{}

func withOfferTiming(ctx context.Context) (context.Context, *offerTiming) {
	t := &offerTiming{start: time.Now(), ms: map[string]time.Duration{}}
	return context.WithValue(ctx, offerTimingKey{}, t), t
}

// offerTimingFrom is the offer's timing, nil outside HandleOffer (all methods
// accept a nil receiver).
func offerTimingFrom(ctx context.Context) *offerTiming {
	t, _ := ctx.Value(offerTimingKey{}).(*offerTiming)
	return t
}

func (t *offerTiming) since(stage string, start time.Time) {
	if t == nil {
		return
	}
	d := time.Since(start)
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.ms[stage]; !ok {
		t.order = append(t.order, stage)
	}
	t.ms[stage] += d
}

func (t *offerTiming) setPath(path, why string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.path, t.why = path, why
	t.mu.Unlock()
}

// setOutcome records how the offer was answered; the first answer counts (a
// reject that turns into a drop past the deadline is a drop).
func (t *offerTiming) setOutcome(outcome string) {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.outcome == "" {
		t.outcome = outcome
	}
	t.mu.Unlock()
}

func (t *offerTiming) stage(name string) (time.Duration, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	d, ok := t.ms[name]
	return d, ok
}

func roundMs(d time.Duration) float64 {
	return math.Round(float64(d.Microseconds())/100) / 10
}

// attrs are the log attributes; err is the Handler's result.
func (t *offerTiming) attrs(err error) []any {
	t.mu.Lock()
	defer t.mu.Unlock()
	outcome := t.outcome
	if outcome == "" {
		outcome = "none"
		if err != nil {
			outcome = "error"
		}
	}
	out := []any{"path", t.path, "outcome", outcome}
	if t.why != "" {
		out = append(out, "cold_reason", t.why)
	}
	for _, name := range t.order {
		out = append(out, name+"_ms", roundMs(t.ms[name]))
	}
	return append(out, "total_ms", roundMs(time.Since(t.start)))
}

func (d *Dispatcher) logOfferTiming(t *offerTiming, builder string, ticket layout.StoredHash, deadline time.Time, err error) {
	if t == nil || d.cfg.Logger == nil || !d.cfg.Logger.Enabled(context.Background(), slog.LevelInfo) {
		return
	}
	attrs := append([]any{"builder", builder, "ticket", ticket.String()}, t.attrs(err)...)
	attrs = append(attrs, "left_ms", deadline.Sub(d.cfg.Now()).Milliseconds())
	d.cfg.Logger.Info("dispatch offer timing", attrs...)
}
