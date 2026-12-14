package daemon

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/store/layout"
)

func TestAcceptedLiabilitiesCountUntilTheRecordIsInTheState(t *testing.T) {
	a := newAcceptedLiabilities()
	now := time.Unix(1000, 0)
	k1, k2 := layout.StoredHash{1}, layout.StoredHash{2}
	a.stage(k1, big.NewInt(300), now)
	a.stage(k2, big.NewInt(200), now)
	if p := a.pending(100, now); p.Sign() != 0 {
		t.Fatalf("staged offers hold nothing before their accept, pending %s", p)
	}
	a.accepted(k1, now)
	a.accepted(k2, now)
	if p := a.pending(100, now); p.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("pending %s, want 500", p)
	}
	a.recorded(k1, 105)
	if p := a.pending(104, now); p.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("a record above the evaluation height still counts: pending %s, want 500", p)
	}
	if p := a.pending(105, now); p.Cmp(big.NewInt(200)) != 0 {
		t.Fatalf("a record in the state at the height no longer counts: pending %s, want 200", p)
	}
	a.release(k2)
	if p := a.pending(105, now); p.Sign() != 0 {
		t.Fatalf("a released ticket holds nothing, pending %s", p)
	}
	k3 := layout.StoredHash{3}
	a.stage(k3, big.NewInt(7), now)
	a.accepted(k3, now)
	if p := a.pending(1, now.Add(acceptedLiabilityTTL+time.Second)); p.Sign() != 0 {
		t.Fatalf("an entry nothing released expires, pending %s", p)
	}
}

// D9: under a burst this node accepted more orders than its bond covers, because each check
// read the bond at a height where the orders accepted a moment before were not recorded yet; the
// chain then recorded the later ones as WORKER_DISPATCH_INELIGIBLE and jailed the node. An
// accepted ticket's liability now counts until its record is in the state: with the bond taken
// by accepted orders, the next offer is refused NO_CAPACITY winner_ineligible instead.
func TestAcceptedButUnrecordedLiabilityRefusesTheNextOffer(t *testing.T) {
	x := newDispatchHarness(t, 4, nil)
	if err := x.handle(context.Background()); err != nil {
		t.Fatalf("first offer: %v", err)
	}
	ticket := layout.StoredHash(x.fx.ticketHash())
	held := x.d.liab.pending(0, x.now)
	if held.Sign() <= 0 {
		t.Fatal("the accepted ticket holds no liability")
	}
	// Another accepted, unrecorded order takes the rest of the bond.
	other := layout.StoredHash{0xee}
	x.d.liab.stage(other, big.NewInt(1<<62), x.now)
	x.d.liab.accepted(other, x.now)
	x.d.liab.release(ticket)
	x2 := newDispatchHarness(t, 4, nil)
	x2.d.liab = x.d.liab
	if err := x2.handle(context.Background()); err != nil {
		t.Fatalf("second offer: %v", err)
	}
	if rec := x2.record(t); rec.State == layout.DispatchAccepted {
		t.Fatal("the offer was accepted although accepted orders hold the whole bond")
	}
}
