package daemon

import (
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/imgvid"
)

func TestDiffusionGenerateBound(t *testing.T) {
	var defaults imgvid.GenerateTimeouts
	const w720 = 74000
	full := defaults.For(w720) // 67 minutes
	// No deadline, no height or no block interval: the W bound alone.
	for _, c := range [][3]uint64{{0, 1000, 800}, {1000, 0, 800}, {1000, 2000, 0}} {
		if got := generateBound(defaults, w720, c[0], c[1], time.Duration(c[2])*time.Millisecond); got != full {
			t.Fatalf("%v: %v, want %v", c, got, full)
		}
	}
	// The devnet bucket: 100000 blocks at 0.8 s is far beyond the W bound.
	if got := generateBound(defaults, w720, 1_000_000, 1_100_000, 800*time.Millisecond); got != full {
		t.Fatalf("devnet: %v, want %v", got, full)
	}
	// A deadline 1000 blocks away at 0.8 s caps it at 800 s.
	if got := generateBound(defaults, w720, 1000, 2000, 800*time.Millisecond); got != 800*time.Second {
		t.Fatalf("capped: %v, want 800s", got)
	}
	// At or past the deadline: the short floor, so a committed request can
	// still be read back.
	for _, deadline := range []uint64{1000, 900} {
		if got := generateBound(defaults, w720, 1000, deadline, time.Second); got != minGenerateTimeout {
			t.Fatalf("deadline %d: %v, want %v", deadline, got, minGenerateTimeout)
		}
	}
}

// The bound is capped with the larger of the configured and the measured
// block interval: a chain measured slower than configured, or configured
// slower than measured, never cuts a generation short of its deadline.
func TestDiffusionBlockIntervalIsTheLargerFigure(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	measure := func(d *DiffusionWorker, per time.Duration) {
		for i := uint64(0); i < 5; i++ {
			d.clock.observe(100+i, start.Add(time.Duration(i)*per))
		}
	}
	for _, c := range []struct {
		configured, measured, want time.Duration
	}{
		{0, 0, 0},
		{time.Second, 0, time.Second},
		{0, 2 * time.Second, 2 * time.Second},
		{500 * time.Millisecond, 2 * time.Second, 2 * time.Second}, // the chain slowed below the configured pace
		{3 * time.Second, time.Second, 3 * time.Second},
	} {
		d := &DiffusionWorker{cfg: DiffusionWorkerConfig{BlockInterval: c.configured}, clock: blockClock{maxAge: diffusionClockMaxAge}}
		if c.measured > 0 {
			measure(d, c.measured)
		}
		if got := d.blockInterval(); got != c.want {
			t.Fatalf("configured %v measured %v: %v, want %v", c.configured, c.measured, got, c.want)
		}
	}
}
