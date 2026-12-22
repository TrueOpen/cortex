package daemon

import (
	"context"
	"sync"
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

// liveClock is a test clock that runs in real time from a fixed start, plus
// the steps skipped by hand: the Builder gap is waited out on real timers and
// then checked against this clock.
type liveClock struct {
	mu   sync.Mutex
	base time.Time
	at   time.Time
	off  time.Duration
}

func newLiveClock() *liveClock { return &liveClock{base: time.Now(), at: time.UnixMilli(10_000_000)} }

func (c *liveClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.at.Add(c.off + time.Since(c.base))
}

func (c *liveClock) skip(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.off += d
}

func newLiveHRHarness(t *testing.T, minChange time.Duration, tweak func(*StandingHandraiseConfig)) (*hrHarness, *liveClock, func(dt time.Duration, height uint64)) {
	t.Helper()
	clk := newLiveClock()
	x := newHRHarness(t, func(c *StandingHandraiseConfig) {
		c.MinChange, c.Now = minChange, clk.now
		if tweak != nil {
			tweak(c)
		}
	})
	step := func(dt time.Duration, height uint64) {
		t.Helper()
		clk.skip(dt)
		x.chain.with(func(f *fakeHandraiseChain) { f.height = height })
		if err := x.h.evaluate(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	step(0, 100)
	step(2*time.Second, 101)
	return x, clk, step
}

// A fast shrink that measured the Builder gap before another handraise went
// out (a full pass, another lease's shrink) checks it again under the send
// lock and waits it out: a Builder refuses a handraise within half the
// minimum change interval of the last, this node never learns of it, and
// current would record a handraise the Builder does not hold.
func TestFastShrinkRechecksTheBuilderGapUnderTheLock(t *testing.T) {
	ctx := context.Background()
	x, clk, _ := newLiveHRHarness(t, 400*time.Millisecond, nil)
	gap := 200*time.Millisecond + minShrinkMargin
	clk.skip(5 * time.Second) // the warm handraise is long past the gap
	n := len(x.a.handraises())
	x.h.sendMu.Lock() // the full pass is about to send
	res := make(chan error, 1)
	go func() { _, err := x.h.shrinkNow(ctx, []string{hrBuilderA}); res <- err }()
	time.Sleep(50 * time.Millisecond) // the fast shrink measured no gap and waits for the lock
	last, _ := x.h.Current(hrBuilderA)
	st := last.State
	st.FreeSlots = 2
	x.h.mu.Lock()
	gen := x.h.sentGen[hrBuilderA]
	x.h.mu.Unlock()
	if err := x.h.send(ctx, hrBuilderA, 101, clk.now(), st, false, 0, 0, &last, "full pass", gen); err != nil {
		x.h.sendMu.Unlock()
		t.Fatal(err)
	}
	full, _ := x.h.Current(hrBuilderA)
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 1 })
	x.h.sendMu.Unlock()
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	hs := x.a.handraises()
	if len(hs) != n+2 || hs[n+1].GetFreeSlotCount() != 1 {
		t.Fatalf("want the full pass's handraise and then the fast shrink (free 1), got %d new", len(hs)-n)
	}
	fast, _ := x.h.Current(hrBuilderA)
	if d := fast.sentAt().Sub(full.sentAt()); d < gap {
		t.Fatalf("the fast shrink went %v after the full pass's handraise, inside the Builder gap %v", d, gap)
	}
}

// Two leases from different Builders back to back: their fast shrinks never
// reach one Builder within the gap of each other.
func TestBackToBackFastShrinksKeepTheBuilderGap(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	x, clk, _ := newLiveHRHarness(t, 400*time.Millisecond, nil)
	gap := 200*time.Millisecond + minShrinkMargin
	clk.skip(5 * time.Second)
	go x.h.runShrinks(ctx)
	na, nb := len(x.a.handraises()), len(x.b.handraises())
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 2 })
	x.h.ShrinkSoon(hrBuilderA) // A's offer took a slot: B is told
	deadline := time.Now().Add(3 * time.Second)
	for len(x.b.handraises()) == nb && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	first, _ := x.h.Current(hrBuilderB)
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 1 })
	x.h.ShrinkSoon("trueopen1notaconfiguredbuilder") // another Builder's offer took the next one: A and B are told
	deadline = time.Now().Add(3 * time.Second)
	for len(x.b.handraises()) < nb+2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	if hs := x.b.handraises(); len(hs) != nb+2 || hs[nb].GetFreeSlotCount() != 2 || hs[nb+1].GetFreeSlotCount() != 1 {
		t.Fatalf("B: want two fast shrinks (free 2, then 1), got %d new", len(hs)-nb)
	}
	second, _ := x.h.Current(hrBuilderB)
	if d := second.sentAt().Sub(first.sentAt()); d < gap {
		t.Fatalf("B's second shrink went %v after the first, inside the Builder gap %v", d, gap)
	}
	if hs := x.a.handraises(); len(hs) != na+1 || hs[na].GetFreeSlotCount() != 1 {
		t.Fatalf("A: want one fast shrink (free 1), got %d new", len(hs)-na)
	}
}

// A shrink signed on chain facts not read at its height keeps the expiry of
// the handraise it replaces: it takes away in time too, and never extends an
// eligibility the node may have lost since the facts were read.
func TestShrinkOnReusedFactsNeverExtendsTheExpiry(t *testing.T) {
	x, clk, step := newLiveHRHarness(t, 400*time.Millisecond, func(c *StandingHandraiseConfig) { c.FactsMaxAgeBlocks = 5 })
	warm, _ := x.h.Current(hrBuilderA) // facts and handraise at 101
	reads := x.chain.calls()
	// A pass at 103 shrinks on the facts from 101.
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 2 })
	step(time.Second, 103)
	if x.chain.calls() != reads {
		t.Fatal("the shrink read the chain")
	}
	pass, _ := x.h.Current(hrBuilderA)
	if pass.State.FreeSlots != 2 || pass.ExpiryHeight > warm.ExpiryHeight {
		t.Fatalf("pass shrink: free %d expiry %d, want free 2 and expiry at most %d", pass.State.FreeSlots, pass.ExpiryHeight, warm.ExpiryHeight)
	}
	// A fast shrink at 103 on the facts from 101.
	clk.skip(time.Second)
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 1 })
	if err := x.h.RefreshCapacity(context.Background(), hrBuilderA); err != nil {
		t.Fatal(err)
	}
	fast, _ := x.h.Current(hrBuilderA)
	if fast.State.FreeSlots != 1 || fast.ExpiryHeight > warm.ExpiryHeight {
		t.Fatalf("fast shrink: free %d expiry %d, want free 1 and expiry at most %d", fast.State.FreeSlots, fast.ExpiryHeight, warm.ExpiryHeight)
	}
	if x.chain.calls() != reads {
		t.Fatal("the fast shrink read the chain")
	}
	// The heartbeat reads the facts at its height and may extend again.
	step(10*time.Second, 106)
	hb, _ := x.h.Current(hrBuilderA)
	if x.chain.calls() == reads || hb.ExpiryHeight <= warm.ExpiryHeight {
		t.Fatalf("heartbeat at 106: expiry %d (warm %d), chain reads %d", hb.ExpiryHeight, warm.ExpiryHeight, x.chain.calls()-reads)
	}
}

// With facts read at the height, a shrink gets the full lifetime as before.
func TestShrinkOnFreshFactsKeepsTheFullLifetime(t *testing.T) {
	x, _, step := newLiveHRHarness(t, 400*time.Millisecond, nil)
	warm, _ := x.h.Current(hrBuilderA)
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 2 })
	step(time.Second, 103)
	cur, _ := x.h.Current(hrBuilderA)
	if cur.State.FreeSlots != 2 || cur.ExpiryHeight <= warm.ExpiryHeight {
		t.Fatalf("shrink on facts read at 103: free %d expiry %d, want a later expiry than %d", cur.State.FreeSlots, cur.ExpiryHeight, warm.ExpiryHeight)
	}
}
