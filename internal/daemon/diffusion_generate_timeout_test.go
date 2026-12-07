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
