package daemon

import (
	"context"
	"log/slog"
	"time"

	"github.com/TrueOpen/cortex/internal/builderdirectory"
)

// BuilderWarmInterval re-resolves the configured Builders inside the
// directory cache's window, so a resolution on a task's hot path finds the
// entry fresh. Two thirds of the window leaves room for a slow read.
const BuilderWarmInterval = builderdirectory.DefaultCacheTTL * 2 / 3

// BuilderEndpointWarmer keeps the resolved endpoints of the configured
// Builders in the directory cache.
//
// A task's output stream resolves its dispatching Builder before it opens
// (resolve_builders_ms). On a miss that is several chain reads; across
// continents it measured 1.6 seconds on the devnet, while the engine had its
// first frame after 0.8 seconds - the frame waited for the resolution. Orders
// on a quiet network arrive further apart than the cache window, so the miss
// was the common case. The readiness controller already keeps one Builder warm
// on every tick; this keeps every configured Builder warm.
//
// It changes nothing about staleness: entries still live for the cache window
// and are dropped by the same invalidations; only the read that refills them
// moves off the task's path. A failed read is retried at the next tick and the
// task path resolves as before.
type BuilderEndpointWarmer struct {
	endpoints BuilderEndpointResolver
	builders  []string
	interval  time.Duration
	log       *slog.Logger
	failed    map[string]bool
}

// NewBuilderEndpointWarmer returns nil when there is nothing to warm.
func NewBuilderEndpointWarmer(endpoints BuilderEndpointResolver, builders []string, interval time.Duration, logger *slog.Logger) *BuilderEndpointWarmer {
	if endpoints == nil || len(builders) == 0 {
		return nil
	}
	if interval <= 0 {
		interval = BuilderWarmInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &BuilderEndpointWarmer{endpoints: endpoints, builders: append([]string(nil), builders...), interval: interval,
		log: logger.With("component", "builder-warm"), failed: map[string]bool{}}
}

// Run warms until ctx ends.
func (w *BuilderEndpointWarmer) Run(ctx context.Context) error {
	t := time.NewTicker(w.interval)
	defer t.Stop()
	for {
		w.Warm(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// Warm resolves every configured Builder once. A failure is logged when it
// starts and when it clears, not at every tick.
func (w *BuilderEndpointWarmer) Warm(ctx context.Context) {
	for _, builder := range w.builders {
		if ctx.Err() != nil {
			return
		}
		resolve := w.endpoints.ResolveBuilderEndpoint
		if warmer, ok := w.endpoints.(interface {
			WarmBuilderEndpoint(context.Context, string) (BuilderEndpoint, error)
		}); ok {
			resolve = warmer.WarmBuilderEndpoint
		}
		_, err := resolve(ctx, builder)
		switch {
		case err != nil && !w.failed[builder]:
			w.failed[builder] = true
			w.log.Warn("cannot resolve a configured Builder ahead of its tasks; tasks resolve it themselves", "builder", builder, "error", err)
		case err == nil && w.failed[builder]:
			delete(w.failed, builder)
			w.log.Info("configured Builder resolves again", "builder", builder)
		}
	}
}
