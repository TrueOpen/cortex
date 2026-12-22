package daemon

import (
	"context"
	"testing"
	"time"
)

func TestHandraiseStateDominatedBy(t *testing.T) {
	p1, p2 := HandraiseProfile{Version: 1}, HandraiseProfile{Version: 2}
	prev := handraiseState{Member: memberRef{Slot: 1}, AuthNonce: 7, Profiles: []HandraiseProfile{p1, p2}, FreeSlots: 2}
	for _, tc := range []struct {
		name string
		s    handraiseState
		want bool
	}{
		{"same", prev, true},
		{"fewer slots", handraiseState{Member: prev.Member, AuthNonce: 7, Profiles: prev.Profiles, FreeSlots: 0}, true},
		{"fewer profiles", handraiseState{Member: prev.Member, AuthNonce: 7, Profiles: []HandraiseProfile{p2}, FreeSlots: 2}, true},
		{"more slots", handraiseState{Member: prev.Member, AuthNonce: 7, Profiles: prev.Profiles, FreeSlots: 3}, false},
		{"fewer slots but a new profile", handraiseState{Member: prev.Member, AuthNonce: 7,
			Profiles: []HandraiseProfile{p1, {Version: 3}}, FreeSlots: 1}, false},
		{"another member", handraiseState{Member: memberRef{Slot: 2}, AuthNonce: 7, Profiles: prev.Profiles, FreeSlots: 0}, false},
		{"another key nonce", handraiseState{Member: prev.Member, AuthNonce: 8, Profiles: prev.Profiles, FreeSlots: 0}, false},
	} {
		if got := tc.s.dominatedBy(prev); got != tc.want {
			t.Errorf("%s: dominatedBy = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// RefreshCapacity signs the shrink from the chain facts already held: no
// chain read, and no wait for a full pass holding evalMu (which on the
// testnet spent 2.8 s reading the chain while the Dispatcher's work lock
// waited behind it).
func TestRefreshCapacityShrinksWithoutReadingTheChain(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	n := len(x.a.handraises())
	reads := x.chain.calls()
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 1 })
	x.now = x.now.Add(5 * time.Second) // well past half the minimum change interval
	x.h.evalMu.Lock()                  // a full pass is reading the chain
	done := make(chan error, 1)
	go func() { done <- x.h.RefreshCapacity(context.Background(), hrBuilderA) }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		x.h.evalMu.Unlock()
		t.Fatal("RefreshCapacity waited for the full pass")
	}
	x.h.evalMu.Unlock()
	hs := x.a.handraises()
	if len(hs) != n+1 || hs[n].GetFreeSlotCount() != 1 || len(hs[n].GetProfiles()) != len(hs[n-1].GetProfiles()) {
		t.Fatalf("want one shrunk handraise to A (free 1, same profiles), got %d new", len(hs)-n)
	}
	if hs[n].GetIssuedHeight() != 101 || hs[n].GetHandraiseNonce() != 1 {
		t.Fatalf("(issued, nonce) = (%d, %d), want (101, 1)", hs[n].GetIssuedHeight(), hs[n].GetHandraiseNonce())
	}
	if got := x.chain.calls(); got != reads {
		t.Fatalf("the fast shrink made %d chain reads", got-reads)
	}
	if len(x.b.handraises()) != n {
		t.Fatal("a capacity refresh for A re-signed B's handraise")
	}
	// Already matching: nothing more is signed.
	if err := x.h.RefreshCapacity(context.Background(), hrBuilderA); err != nil || len(x.a.handraises()) != n+1 {
		t.Fatalf("a second refresh = %v, %d handraises", err, len(x.a.handraises())-n)
	}
}

// The fast path only ever takes away: a refresh that would offer more falls
// back to the full pass (chain facts read at the committed height).
func TestRefreshCapacityNeverGrowsFromHeldFacts(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 5 })
	x.now = x.now.Add(5 * time.Second)
	x.chain.with(func(f *fakeHandraiseChain) { f.height = 103 })
	reads := x.chain.calls()
	if err := x.h.RefreshCapacity(context.Background(), hrBuilderA); err != nil {
		t.Fatal(err)
	}
	hs := x.a.handraises()
	if last := hs[len(hs)-1]; last.GetFreeSlotCount() != 5 || last.GetIssuedHeight() != 103 {
		t.Fatalf("growth = free %d at %d, want 5 at 103 from a full pass", last.GetFreeSlotCount(), last.GetIssuedHeight())
	}
	if x.chain.calls() == reads {
		t.Fatal("growth was signed without reading the chain")
	}
}

// A fast shrink that follows the last handraise closer than half the minimum
// change interval waits that out: a Builder refuses it otherwise and goes on
// offering the slot.
func TestFastShrinkKeepsTheBuildersMinimumGap(t *testing.T) {
	x := newHRHarness(t, func(c *StandingHandraiseConfig) { c.MinChange = 400 * time.Millisecond })
	x.warm()
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 0 })
	start := time.Now()
	if _, err := x.h.shrinkNow(context.Background(), x.h.builders); err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 200*time.Millisecond+shrinkMargin {
		t.Fatalf("waited %v, want at least half the interval plus the margin", waited)
	}
	for _, q := range []*fakeEnqueuer{x.a, x.b} {
		if hs := q.handraises(); hs[len(hs)-1].GetFreeSlotCount() != 0 {
			t.Fatal("the shrink was not sent to every Builder")
		}
	}
}

// With chain_facts_max_age_blocks, passes that hold the offer reuse facts a
// few blocks old; growth and the heartbeat still read them at their height.
func TestChainFactsReusedOnlyForHoldingOrShrinking(t *testing.T) {
	x := newHRHarness(t, func(c *StandingHandraiseConfig) { c.FactsMaxAgeBlocks = 5 })
	x.warm() // facts at 101
	reads := x.chain.calls()
	x.step(500*time.Millisecond, 102)
	x.step(500*time.Millisecond, 103)
	if got := x.chain.calls(); got != reads {
		t.Fatalf("holding passes at 102 and 103 made %d chain reads", got-reads)
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 1 })
	x.step(100*time.Millisecond, 104) // shrink from facts 3 blocks old
	if got := x.chain.calls(); got != reads {
		t.Fatalf("a shrink made %d chain reads", got-reads)
	}
	if hs := x.a.handraises(); hs[len(hs)-1].GetFreeSlotCount() != 1 {
		t.Fatal("the shrink was not sent")
	}
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 3 })
	x.step(3*time.Second, 105) // growth after the minimum interval
	if x.chain.calls() == reads {
		t.Fatal("growth was decided on reused facts")
	}
	if hs := x.a.handraises(); hs[len(hs)-1].GetFreeSlotCount() != 3 || hs[len(hs)-1].GetIssuedHeight() != 105 {
		t.Fatal("the growth was not sent at 105")
	}
	reads = x.chain.calls()
	x.step(500*time.Millisecond, 106) // holding again: facts from 105 serve
	if x.chain.calls() != reads {
		t.Fatal("a holding pass right after a fresh read read the chain again")
	}
	x.step(10*time.Second, 107) // heartbeat keeps the offer alive: fresh facts
	if x.chain.calls() == reads {
		t.Fatal("a heartbeat was signed on reused facts")
	}
	x.step(500*time.Millisecond, 120) // facts older than the bound: read again
	reads = x.chain.calls()
	x.step(500*time.Millisecond, 126)
	if x.chain.calls() == reads {
		t.Fatal("facts more than 5 blocks old were reused")
	}
}

// Off (the default), every new height reads the chain facts again, as before.
func TestChainFactsReadEveryHeightByDefault(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	reads := x.chain.calls()
	x.step(500*time.Millisecond, 102)
	if x.chain.calls() == reads {
		t.Fatal("a new height did not read the chain facts")
	}
}

// ShrinkSoon leaves out the Builder whose offer took the slot: it is waiting
// on this node's answer, and a handraise ahead of the offer's input read on
// its stream would only delay the order.
func TestShrinkSoonSkipsTheOfferingBuilder(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	na, nb := len(x.a.handraises()), len(x.b.handraises())
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 2 })
	x.now = x.now.Add(5 * time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go x.h.runShrinks(ctx)
	x.h.ShrinkSoon(hrBuilderA)
	deadline := time.Now().Add(5 * time.Second)
	for len(x.b.handraises()) == nb && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if hs := x.b.handraises(); len(hs) != nb+1 || hs[nb].GetFreeSlotCount() != 2 {
		t.Fatalf("B: want one shrunk handraise (free 2), got %d new", len(hs)-nb)
	}
	if len(x.a.handraises()) != na {
		t.Fatal("the offering Builder A got the fast shrink")
	}
}
