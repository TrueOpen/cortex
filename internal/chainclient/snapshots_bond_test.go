package chainclient

import "testing"

// EffectiveBond is the chain's EffectiveActiveBond: active_bond from
// effective_bond_epoch on, the stored figure (never above active_bond) before,
// and the lower of the two when the epoch length is unknown.
func TestServiceBondEffectiveBondFollowsTheChain(t *testing.T) {
	bond := ServiceBondSnapshot{ActiveBond: 1_000, EffectiveActiveBond: 600, EffectiveBondEpoch: 10, ReservedLiability: 550}
	for _, c := range []struct {
		height, epochLength, effective, available uint64
	}{
		{999, 100, 600, 50},      // epoch 9: the top-up is not in force
		{1_000, 100, 1_000, 450}, // epoch 10: it is
		{5_000, 0, 600, 50},      // epoch unknown: the lower figure
	} {
		if got := bond.EffectiveBond(c.height, c.epochLength); got != c.effective {
			t.Fatalf("height %d: effective %d, want %d", c.height, got, c.effective)
		}
		if got := bond.AvailableBond(c.height, c.epochLength); got != c.available {
			t.Fatalf("height %d: available %d, want %d", c.height, got, c.available)
		}
	}
	// A stored figure above active_bond (a slash after the snapshot) is capped.
	slashed := ServiceBondSnapshot{ActiveBond: 400, EffectiveActiveBond: 600, EffectiveBondEpoch: 10}
	if got := slashed.EffectiveBond(500, 100); got != 400 {
		t.Fatalf("slashed: %d", got)
	}
	// Reserved above the bond in force leaves nothing available.
	if got := (ServiceBondSnapshot{ActiveBond: 100, ReservedLiability: 200}).AvailableBond(1, 1); got != 0 {
		t.Fatalf("over-reserved: %d", got)
	}
}
