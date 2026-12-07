package imgvid

import (
	"testing"
	"time"
)

func TestGenerateTimeoutScalesWithW(t *testing.T) {
	var defaults GenerateTimeouts
	// A small W keeps about the old fixed bound.
	if got := defaults.For(1000); got < DefaultGenerateTimeout || got > DefaultGenerateTimeout+time.Minute {
		t.Fatalf("small W: %v, want about %v", got, DefaultGenerateTimeout)
	}
	// Wan 720p: W = 74000 is 740 s of nominal GPU time; 20 m + 3 x 740 s + 10 m.
	if got, want := defaults.For(74000), 67*time.Minute; got != want {
		t.Fatalf("720p: %v, want %v", got, want)
	}
	if got := defaults.For(74000); got < 2*27*time.Minute {
		t.Fatalf("720p bound %v leaves no headroom over the 27 minutes seen on a shared host", got)
	}
	custom := GenerateTimeouts{Base: 5 * time.Minute, WorkFactor: 2, QueueWait: time.Hour}
	if got, want := custom.For(74000), 5*time.Minute+2*740*time.Second+time.Hour; got != want {
		t.Fatalf("custom: %v, want %v", got, want)
	}
	// generate_timeout_ms set: the same fixed bound for every W, as before.
	fixed := GenerateTimeouts{Fixed: 30 * time.Minute, Base: time.Hour}
	if fixed.For(1) != 30*time.Minute || fixed.For(74000) != 30*time.Minute {
		t.Fatal("a fixed bound must not scale")
	}
	if got := defaults.For(^uint64(0)); got <= 0 {
		t.Fatalf("an absurd W overflowed: %v", got)
	}
}
