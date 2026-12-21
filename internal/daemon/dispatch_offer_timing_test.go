package daemon

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuf is a log sink safe for the Dispatcher's goroutines.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) timingLines() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []string
	for _, line := range strings.Split(l.b.String(), "\n") {
		if strings.Contains(line, `msg="dispatch offer timing"`) {
			out = append(out, line)
		}
	}
	return out
}

func newTimedWarmHarness(t *testing.T) (*dispatchHarness, *lockedBuf) {
	t.Helper()
	buf := &lockedBuf{}
	x := newDispatchHarness(t, 4, func(cfg *DispatcherConfig) {
		cfg.Chain = &slowDispatchChain{DispatchChainView: cfg.Chain}
		cfg.Logger = slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	})
	return x, buf
}

func wantFields(t *testing.T, line string, fields ...string) {
	t.Helper()
	for _, f := range fields {
		if !strings.Contains(line, f) {
			t.Fatalf("timing line lacks %q:\n%s", f, line)
		}
	}
}

// 2026-12-21: every offer leaves one INFO "dispatch offer timing" line saying
// which path answered it, why a cold one was cold, and where the time went.
func TestOfferTimingLineNamesThePathAndTheStages(t *testing.T) {
	ctx := context.Background()
	x, buf := newTimedWarmHarness(t)

	// No held set yet: cold, with the committed-height read and the prefetch timed.
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	x.lastIsAccept(t)
	lines := buf.timingLines()
	if len(lines) != 1 {
		t.Fatalf("%d timing lines for one offer, want 1: %v", len(lines), lines)
	}
	wantFields(t, lines[0], "path=cold", "cold_reason=no_warm_set", "outcome=accept",
		"committed_height_ms=", "prefetch_ms=", "prechecks_ms=", "eval_ms=", "lock_wait_ms=", "persist_ms=", "lease_ms=", "answer_ms=", "total_ms=", "left_ms=")

	// Held set at the committed height: warm, and no committed-height read.
	x.d.warmOnce(ctx)
	x.nextOffer(2)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	x.lastIsAccept(t)
	lines = buf.timingLines()
	if len(lines) != 2 {
		t.Fatalf("%d timing lines after two offers, want 2", len(lines))
	}
	wantFields(t, lines[1], "path=warm", "outcome=accept", "warm_eval_ms=")
	if strings.Contains(lines[1], "committed_height_ms=") || strings.Contains(lines[1], "cold_reason=") {
		t.Fatalf("a warm answer reports a cold read:\n%s", lines[1])
	}
}

func TestOfferTimingLineReportsALocalReject(t *testing.T) {
	ctx := context.Background()
	x, buf := newTimedWarmHarness(t)
	x.d.cfg.MaxOutputTokens = 127 // the fixture order asks for 128
	x.d.warmOnce(ctx)
	if err := x.handle(ctx); err != nil {
		t.Fatal(err)
	}
	lines := buf.timingLines()
	if len(lines) != 1 {
		t.Fatalf("%d timing lines, want 1", len(lines))
	}
	wantFields(t, lines[0], "path=local", "outcome=reject", "answer_ms=")
}

// The timing does not change an answer: a dropped offer (the accept deadline
// already passed) is still reported, as a drop, and nothing is signed.
func TestOfferTimingLineReportsADrop(t *testing.T) {
	ctx := context.Background()
	x, buf := newTimedWarmHarness(t)
	x.now = x.now.Add(3 * time.Second) // the fixture deadline is 2 s after the harness clock
	if err := x.handle(ctx); err == nil {
		t.Fatal("an offer past its accept deadline must be dropped")
	}
	if n := len(x.a.messages()); n != 0 {
		t.Fatalf("%d messages sent for a dropped offer", n)
	}
	lines := buf.timingLines()
	if len(lines) != 1 {
		t.Fatalf("%d timing lines, want 1", len(lines))
	}
	wantFields(t, lines[0], "outcome=drop")
}
