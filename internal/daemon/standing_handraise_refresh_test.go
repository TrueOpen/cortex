package daemon

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestStandingHandraiseRefreshSignsAtOnce(t *testing.T) {
	x := newHRHarness(t, nil)
	x.warm()
	n := len(x.a.handraises())
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 0 })
	x.now = x.now.Add(2 * time.Second) // past the Builder gap
	if err := x.h.Refresh(context.Background(), hrBuilderA); err != nil {
		t.Fatal(err)
	}
	hs := x.a.handraises()
	if len(hs) != n+1 || hs[len(hs)-1].GetFreeSlotCount() != 0 {
		t.Fatalf("Refresh must sign and enqueue the shrunk handraise before returning, got %d handraises", len(hs))
	}
}

// A failure toward another Builder does not fail a Refresh for this one, and
// a Builder whose enqueue is backing off cannot be refreshed.
func TestStandingHandraiseRefreshIsScopedToItsBuilder(t *testing.T) {
	ctx := context.Background()
	x := newHRHarness(t, nil)
	x.warm()
	x.b.setFail(errors.New("outbox down"))
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 0 })
	x.now = x.now.Add(2 * time.Second) // past the Builder gap
	if err := x.h.Refresh(ctx, hrBuilderA); err != nil {
		t.Fatalf("Builder B's failure leaked into A's refresh: %v", err)
	}
	if err := x.h.Refresh(ctx, hrBuilderB); err == nil {
		t.Fatal("B's own refresh fails while its enqueue backs off")
	}
}

// Inside the Builder gap a Refresh signs nothing: the Builder would refuse
// the handraise and keep counting the slot while this node recorded it as
// sent. The shrink goes out once the gap has passed.
func TestStandingHandraiseRefreshHoldsAShrinkInsideTheBuilderGap(t *testing.T) {
	x := newHRHarness(t, nil) // min_change_interval 2 s: the gap is 1.05 s
	x.warm()
	n := len(x.a.handraises())
	before, _ := x.h.Current(hrBuilderA)
	x.local.with(func(l *fakeHandraiseLocal) { l.free = 0 })
	x.now = x.now.Add(100 * time.Millisecond)
	if err := x.h.Refresh(context.Background(), hrBuilderA); err != nil {
		t.Fatal(err)
	}
	if len(x.a.handraises()) != n {
		t.Fatal("a shrink went out inside the Builder gap")
	}
	if cur, _ := x.h.Current(hrBuilderA); cur.Nonce != before.Nonce || cur.State.FreeSlots != before.State.FreeSlots {
		t.Fatalf("a held shrink was recorded as current: %+v", cur)
	}
	x.now = x.now.Add(time.Second)
	if err := x.h.Refresh(context.Background(), hrBuilderA); err != nil {
		t.Fatal(err)
	}
	if hs := x.a.handraises(); len(hs) != n+1 || hs[n].GetFreeSlotCount() != 0 {
		t.Fatalf("past the gap: want the shrink, got %d new", len(hs)-n)
	}
}
