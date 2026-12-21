package daemon

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// gatedQuota is a chain whose Worker quota read hangs until released.
type gatedQuota struct {
	mu      sync.Mutex
	snap    chainclient.WorkerQuotaSnapshot
	gate    chan struct{}
	reads   atomic.Int64
	entered chan struct{}
}

func (g *gatedQuota) WorkerQuota(ctx context.Context, _ string) (chainclient.WorkerQuotaSnapshot, error) {
	g.reads.Add(1)
	g.mu.Lock()
	gate, entered := g.gate, g.entered
	g.mu.Unlock()
	if entered != nil {
		select {
		case entered <- struct{}{}:
		default:
		}
	}
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return chainclient.WorkerQuotaSnapshot{}, ctx.Err()
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.snap, nil
}

// 2026-12-21: a due refresh no longer holds the lock for the read, so an offer
// evaluated meanwhile (inside the Builder's accept window) answers with the
// last answer at once instead of waiting up to chainPauseReadTimeout.
func TestChainPauseRefreshDoesNotBlockOtherCallers(t *testing.T) {
	var nowMu sync.Mutex
	now := time.Unix(1000, 0)
	clock := func() time.Time { nowMu.Lock(); defer nowMu.Unlock(); return now }
	q := &gatedQuota{}
	p := NewChainPause(q, "op", time.Second, clock, nil)
	if _, known := p.Snapshot(context.Background()); !known {
		t.Fatal("first read")
	}

	// The refresh is due and the chain hangs on it.
	q.mu.Lock()
	q.entered = make(chan struct{}, 1)
	q.gate = make(chan struct{})
	q.snap = pausedSnapshot(chainclient.PauseReasonLateSubmission)
	q.mu.Unlock()
	nowMu.Lock()
	now = now.Add(2 * time.Second)
	nowMu.Unlock()
	refreshed := make(chan error, 1)
	go func() { refreshed <- p.Refusal(context.Background()) }() // the handraise loop's pass
	<-q.entered

	// Offers evaluated while it reads answer at once, with the last (unpaused) answer.
	start := time.Now()
	for i := 0; i < 10; i++ {
		if err := p.Refusal(context.Background()); err != nil {
			t.Fatalf("offer during the refresh refused with %v; want the last answer", err)
		}
	}
	if d := time.Since(start); d > 500*time.Millisecond {
		t.Fatalf("offers waited %v for the refresh", d)
	}
	if got := q.reads.Load(); got != 2 {
		t.Fatalf("%d reads; want the one refresh only", got)
	}

	// The refresh brings the pause; from then on offers are refused.
	close(q.gate)
	if err := <-refreshed; err == nil {
		t.Fatal("the refreshing caller must see the new pause")
	}
	if err := p.Refusal(context.Background()); err == nil {
		t.Fatal("after the refresh offers must be refused while the chain pauses")
	}
}

// Before the chain ever answered, callers still wait for the read under way:
// an unknown state is never taken for "not paused" while a read is coming.
func TestChainPauseFirstReadIsWaitedFor(t *testing.T) {
	q := &gatedQuota{gate: make(chan struct{}), snap: pausedSnapshot(chainclient.PauseReasonLateSubmission), entered: make(chan struct{}, 1)}
	p := NewChainPause(q, "op", time.Second, time.Now, nil)
	first := make(chan error, 1)
	go func() { first <- p.Refusal(context.Background()) }()
	<-q.entered
	second := make(chan error, 1)
	go func() { second <- p.Refusal(context.Background()) }()
	select {
	case err := <-second:
		t.Fatalf("second caller answered %v before the first read finished", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(q.gate)
	if err := <-first; err == nil {
		t.Fatal("first caller: paused")
	}
	if err := <-second; err == nil {
		t.Fatal("second caller must get the read's answer (paused), not unknown")
	}
	if got := q.reads.Load(); got != 1 {
		t.Fatalf("%d reads; want one", got)
	}
}
