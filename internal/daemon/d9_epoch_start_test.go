package daemon

import (
	"context"
	"errors"
	"testing"
)

// D9 item 6: an order whose earliest_submit_height is the first block of an epoch reaches this
// node while its cached committed height is one block below: the epoch-start beacon is not
// readable at that height. The offer is evaluated again at a fresh committed height and accepted,
// instead of being dropped (which made the gateway resend the order, +650 ms first token).
func TestOfferAtAnEpochStartIsEvaluatedAgainAtAFreshHeight(t *testing.T) {
	x := newDispatchHarness(t, 2, nil)
	esh := x.fx.order.Order.GetEarliestSubmitHeight()
	x.chain.with(func(f *fakeDispatchChain) {
		f.epochFrom = esh
		f.nextHeights = []uint64{esh - 1, esh}
	})
	if err := x.handle(context.Background()); err != nil {
		t.Fatalf("handle: %v (want the offer accepted after the fresh read)", err)
	}
	if rec := x.record(t); rec.TicketHash.IsZero() {
		t.Fatal("no dispatch record: the offer was not accepted")
	}
}

// The beacon block never comes within the accept window: the first answer (a drop) stands.
func TestOfferAtAnEpochStartStillDropsWhenTheBlockDoesNotCome(t *testing.T) {
	x := newDispatchHarness(t, 2, nil)
	esh := x.fx.order.Order.GetEarliestSubmitHeight()
	x.chain.with(func(f *fakeDispatchChain) {
		f.epochFrom = esh + 100 // never readable here
		f.height = esh - 1
	})
	if err := x.handle(context.Background()); !errors.Is(err, ErrOfferDropped) {
		t.Fatalf("handle = %v, want dropped", err)
	}
}
