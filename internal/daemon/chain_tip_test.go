package daemon

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/store"
)

type tipFake struct {
	now       time.Time
	height    uint64
	err       error
	network   string
	statuses  int
	statusErr error
}

func (f *tipFake) ChainStatus(context.Context) (uint64, string, error) {
	f.statuses++
	return f.height + 1, f.network, f.statusErr
}

func newTipFake() (*tipFake, *ChainTip) {
	f := &tipFake{now: time.Unix(1000, 0), height: 10, network: "c-1"}
	return f, NewChainTip(ChainTipConfig{Interval: 250 * time.Millisecond, Status: f, Now: func() time.Time { return f.now },
		Committed: func(context.Context) (uint64, error) { return f.height, f.err }})
}

func TestChainTipServesHeldHeightAndIdentifiesRarely(t *testing.T) {
	f, tip := newTipFake()
	news := 0
	tip.OnNewBlock(func() { news++ })
	for i := 0; i < 240; i++ { // one minute
		if i%4 == 0 {
			f.height++
		}
		_ = tip.refresh(t.Context())
		if h, id, err := tip.ChainStatus(t.Context()); err != nil || h != f.height || id != "c-1" {
			t.Fatalf("read %d: %d %q %v, want %d", i, h, id, err, f.height)
		}
		f.now = f.now.Add(250 * time.Millisecond)
	}
	if news != 60 || f.statuses != 2 {
		t.Fatalf("%d new-block calls and %d /status in a minute, want 60 and 2", news, f.statuses)
	}
}

func TestChainTipHandsOutNothingItCannotVouchFor(t *testing.T) {
	f, tip := newTipFake()
	held := func() bool { _, _, ok := tip.CommittedTip(); return ok }
	if held() {
		t.Fatal("a height before the first read")
	}
	_ = tip.refresh(t.Context())
	if !held() {
		t.Fatal("no height after a good read")
	}
	f.now = f.now.Add(751 * time.Millisecond)
	if held() {
		t.Fatal("a height older than MaxAge")
	}
	if h, _, err := tip.ChainStatus(t.Context()); err != nil || h != f.height+1 {
		t.Fatalf("a stale tip must ask /status: %d %v", h, err)
	}

	// The endpoint fails and comes back as another chain.
	_ = tip.refresh(t.Context())
	f.err = errors.New("down")
	_ = tip.refresh(t.Context())
	if held() {
		t.Fatal("a height after a failed read")
	}
	f.err, f.network = nil, "c-2"
	_ = tip.refresh(t.Context())
	if _, id, _ := tip.ChainStatus(t.Context()); id != "c-2" {
		t.Fatalf("chain id %q after the endpoint changed", id)
	}

	// A height that went back asks for the chain id at once.
	n := f.statuses
	f.height = 3
	_ = tip.refresh(t.Context())
	if h, _, ok := tip.CommittedTip(); !ok || h != 3 || f.statuses != n+1 {
		t.Fatalf("after a reset: %d %v, %d /status", h, ok, f.statuses-n)
	}
	f.height, f.statusErr = 2, errors.New("down")
	_ = tip.refresh(t.Context())
	if held() {
		t.Fatal("a height whose chain id could not be read")
	}
}

type tipScanner struct {
	tip  *ChainTip
	seen chan uint64
}

func (s tipScanner) FinalizedEvents(_ context.Context, after chainclient.EventPosition) (chainclient.KeeperEventsPage, error) {
	h, _, _ := s.tip.CommittedTip()
	select {
	case s.seen <- h:
	default:
	}
	return chainclient.KeeperEventsPage{ChainHeight: h, FinalizedHeight: after.Height, RangeComplete: true}, nil
}

// A new block starts a scan at once; the scan's own interval is a minute here.
func TestChainTipWakesThePollerOnANewBlock(t *testing.T) {
	var height atomic.Uint64
	height.Store(10)
	f := &tipFake{height: 10, network: "c-1"}
	tip := NewChainTip(ChainTipConfig{Interval: 10 * time.Millisecond, MaxAge: time.Minute, Status: f,
		Committed: func(context.Context) (uint64, error) { return height.Load(), nil }})
	seen := make(chan uint64, 64)
	st, err := store.Open(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = st.Close() }()
	poller := NewKeeperPoller(st, tipScanner{tip, seen}, NewReconciler(ReconcilerOptions{}), KeeperPollerConfig{Interval: time.Minute})
	tip.OnNewBlock(func() { poller.Wake(WakeBlock) })
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{}, 2)
	go func() { _ = tip.Run(ctx); done <- struct{}{} }()
	go func() { _ = poller.Run(ctx); done <- struct{}{} }()
	defer func() { cancel(); <-done; <-done }()
	time.Sleep(50 * time.Millisecond)
	height.Store(11)
	deadline := time.After(5 * time.Second)
	for {
		select {
		case h := <-seen:
			if h == 11 {
				return
			}
		case <-deadline:
			t.Fatal("the new block did not start a scan")
		}
	}
}

func TestChainTipInterval(t *testing.T) {
	for poll, want := range map[time.Duration]time.Duration{500 * time.Millisecond: 250 * time.Millisecond,
		2 * time.Second: time.Second, 10 * time.Second: time.Second, 50 * time.Millisecond: 100 * time.Millisecond} {
		if got := ChainTipInterval(poll); got != want {
			t.Errorf("poll %s: interval %s, want %s", poll, got, want)
		}
	}
}
