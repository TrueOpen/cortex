package daemon

import (
	"context"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"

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

// The chain judges the winner's bond by the bond in force in the record's
// epoch (EffectiveActiveBond), not active_bond: a top-up counts from
// effective_bond_epoch on. Before that epoch the multiple, the min_stake floor
// and the available bond are taken from the stored effective bond, and a bond
// that clears k x the order value by less than the margin is refused too.
func TestOfferBondChecksUseTheBondInForce(t *testing.T) {
	for _, c := range []struct {
		name                       string
		active, effective, reserve uint64
		effectiveEpoch             uint64
		multiple                   uint32
		class                      string // "" accepts
	}{
		// height 150, epoch length 100: epoch 1.
		{"top-up not in force yet", 1_000, 500, 0, 2, 5, classBondBelowOrderMultiple},
		{"top-up in force", 1_000, 500, 0, 1, 5, ""},
		{"no top-up", 1_000, 0, 0, 0, 5, ""},
		{"answer without the stored figure", 1_000, 0, 0, 2, 5, classWinnerIneligible},
		{"inside the margin", 900, 900, 0, 0, 7, classBondBelowOrderMultiple},
		{"clears the margin", 906, 906, 0, 0, 7, ""},
		{"available below min_stake", 1_000, 500, 450, 2, 0, classWinnerIneligible},
		{"available counted from the bond in force", 1_000, 500, 450, 1, 0, ""},
	} {
		x := newDispatchHarness(t, 2, nil)
		x.fx.order.Order.PriceBid = &sharedv1.Amount{AtomicUnits: "1000000"} // W 128: worker_max 128
		x.fx.seal()
		x.chain.with(func(f *fakeDispatchChain) {
			f.liability.WorkerBondOrderValueMultiple = c.multiple
			f.bond.ActiveBond, f.bond.EffectiveActiveBond = chainclient.Uint64String(c.active), chainclient.Uint64String(c.effective)
			f.bond.ReservedLiability, f.bond.EffectiveBondEpoch = chainclient.Uint64String(c.reserve), chainclient.Uint64String(c.effectiveEpoch)
		})
		if err := x.handle(context.Background()); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		rec := x.record(t)
		if c.class != "" {
			if len(rec.Accept) != 0 || rec.RejectClass != c.class {
				t.Fatalf("%s: record %s class %q (%s), want refused %s", c.name, rec.State, rec.RejectClass, rec.StateReason, c.class)
			}
			continue
		}
		if len(rec.Accept) == 0 {
			t.Fatalf("%s: record %s class %q (%s), want accepted", c.name, rec.State, rec.RejectClass, rec.StateReason)
		}
	}
}
