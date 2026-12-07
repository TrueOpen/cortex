package daemon

import (
	"context"
	"testing"

	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// With worker_bond_order_value_multiple set, an order whose value times the
// multiple is above this node's bond is refused LIABILITY_EXHAUSTED (the
// chain confirms the claim and does not count it) instead of accepted and
// then refused at record time. A multiple the bond covers, or none, accepts.
func TestOfferRefusedBelowTheBondMultiple(t *testing.T) {
	for _, c := range []struct {
		multiple uint32
		refused  bool
	}{{0, false}, {1, false}, {100, true}} {
		x := newDispatchHarness(t, 2, nil)
		x.fx.order.Order.PriceBid = &sharedv1.Amount{AtomicUnits: "1000000"} // W 128: worker_max 128
		x.fx.seal()
		x.chain.with(func(f *fakeDispatchChain) { f.liability.WorkerBondOrderValueMultiple = c.multiple })
		if err := x.handle(context.Background()); err != nil {
			t.Fatalf("multiple %d: %v", c.multiple, err)
		}
		rec := x.record(t)
		if c.refused {
			if rec.RejectReason != int32(taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_LIABILITY_EXHAUSTED) || rec.RejectClass != classBondBelowOrderMultiple {
				t.Fatalf("multiple %d: record %s reason %d class %q (%s)", c.multiple, rec.State, rec.RejectReason, rec.RejectClass, rec.StateReason)
			}
			continue
		}
		if len(rec.Accept) == 0 {
			t.Fatalf("multiple %d: record %s class %q (%s), want accepted", c.multiple, rec.State, rec.RejectClass, rec.StateReason)
		}
	}
}
