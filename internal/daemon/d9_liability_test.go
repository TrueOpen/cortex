package daemon

import (
	"context"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/store/layout"
)

// stage reserves need for ticket regardless of the bond (test helper).
func (a *acceptedLiabilities) stage(ticket layout.StoredHash, need *big.Int, now time.Time) {
	if _, ok := a.reserve(ticket, need, ^uint64(0), 0, now); !ok {
		panic("stage: reservation refused")
	}
}

func TestAcceptedLiabilitiesCountUntilTheRecordIsInTheState(t *testing.T) {
	a := newAcceptedLiabilities()
	now := time.Unix(1000, 0)
	k1, k2 := layout.StoredHash{1}, layout.StoredHash{2}
	a.stage(k1, big.NewInt(300), now)
	a.stage(k2, big.NewInt(200), now)
	if p := a.pending(100, now); p.Cmp(big.NewInt(500)) != 0 {
		t.Fatalf("staged offers count from their reservation: pending %s, want 500", p)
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
	k4 := layout.StoredHash{4}
	a.stage(k4, big.NewInt(9), now)
	if p := a.pending(1, now.Add(stagedLiabilityTTL+time.Second)); p.Sign() != 0 {
		t.Fatalf("a reservation nothing accepted lapses, pending %s", p)
	}
	k5 := layout.StoredHash{5}
	a.stage(k5, big.NewInt(9), now)
	a.unstage(k5)
	if p := a.pending(1, now); p.Sign() != 0 {
		t.Fatalf("a refused offer's reservation goes back, pending %s", p)
	}
}

// D9 round-01 #3: two offers evaluated at once against a bond that covers one of them. The check
// and the reservation are one step, so exactly one passes, whatever the interleaving.
func TestConcurrentReservationsCannotBothTakeTheLastOfTheBond(t *testing.T) {
	for round := 0; round < 200; round++ {
		a := newAcceptedLiabilities()
		now := time.Unix(1000, 0)
		var wg sync.WaitGroup
		var passed atomic.Int32
		start := make(chan struct{})
		for i := 0; i < 2; i++ {
			wg.Add(1)
			go func(k byte) {
				defer wg.Done()
				<-start
				if _, ok := a.reserve(layout.StoredHash{k}, big.NewInt(600), 1000, 50, now); ok {
					passed.Add(1)
				}
			}(byte(i + 1))
		}
		close(start)
		wg.Wait()
		if n := passed.Load(); n != 1 {
			t.Fatalf("round %d: %d of two offers passed on a bond that covers one", round, n)
		}
	}
	// The same ticket re-evaluated does not count against itself.
	a := newAcceptedLiabilities()
	now := time.Unix(1000, 0)
	if _, ok := a.reserve(layout.StoredHash{1}, big.NewInt(600), 1000, 50, now); !ok {
		t.Fatal("first reservation refused")
	}
	if _, ok := a.reserve(layout.StoredHash{1}, big.NewInt(600), 1000, 50, now); !ok {
		t.Fatal("a ticket's own reservation counted against its re-evaluation")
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

// D9 round-01 #3, through the offer path: an offer still being evaluated (staged, not yet
// accepted) holds the bond, so a second offer evaluated meanwhile is refused instead of both being
// accepted and the later one recorded WORKER_DISPATCH_INELIGIBLE.
func TestAStagedOfferRefusesAConcurrentOne(t *testing.T) {
	x := newDispatchHarness(t, 4, nil)
	x.d.liab.stage(layout.StoredHash{0xee}, big.NewInt(1<<62), x.now)
	if err := x.handle(context.Background()); err != nil {
		t.Fatalf("offer: %v", err)
	}
	if rec := x.record(t); rec.State == layout.DispatchAccepted {
		t.Fatal("the offer was accepted although another offer's reservation holds the whole bond")
	}
	if p := x.d.liab.stagedNeed(layout.StoredHash(x.fx.ticketHash())); p != nil {
		t.Fatalf("a refused offer kept its reservation %s", p)
	}
}

// D9 round-01 #9: the liability of an accepted, unrecorded ticket is stored with its record and
// counted again after a restart.
func TestAcceptedLiabilityIsRecoveredAfterARestart(t *testing.T) {
	x := newDispatchHarness(t, 4, nil)
	if err := x.handle(context.Background()); err != nil {
		t.Fatalf("offer: %v", err)
	}
	rec := x.record(t)
	if rec.State != layout.DispatchAccepted || rec.LiabilityNeed == "" {
		t.Fatalf("accepted record = state %v liability %q, want accepted with its liability", rec.State, rec.LiabilityNeed)
	}
	held := x.d.liab.pending(0, x.now)
	x.d.liab = newAcceptedLiabilities() // the restart
	if err := x.d.recoverAcceptedLiabilities(context.Background()); err != nil {
		t.Fatal(err)
	}
	if p := x.d.liab.pending(0, x.now); p.Cmp(held) != 0 {
		t.Fatalf("recovered %s, want %s", p, held)
	}
}
