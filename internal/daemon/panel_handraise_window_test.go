package daemon

import (
	"context"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/chainclient"
)

// A first panel round that could not form a panel gets a new candidate window
// for the same round. The Builder's next OPEN_VERIFY for the same task and
// round then gets a fresh hand-raise in the new window; a repeat of the
// OPEN_VERIFY while the chain still shows the window already raised in sends
// nothing.
func TestPanelHandraiseIsRaisedAgainInANewWindowOfTheSameRound(t *testing.T) {
	h := newPanelHarness(t)
	capacity := auditduty.NewPanelCapacity(1)
	h.p.cfg.Capacity = capacity
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	if len(h.sender.sent) != 1 || h.sender.sent[0].GetExpiryHeight() != 500 {
		t.Fatalf("first window: sent %d", len(h.sender.sent))
	}
	// A duplicate OPEN_VERIFY for the same window: nothing more.
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	if len(h.sender.sent) != 1 {
		t.Fatalf("a duplicate OPEN_VERIFY for the same window was answered again: sent %d", len(h.sender.sent))
	}
	// The chain froze a new window for round 2: new close height, new slot.
	next := panelMember()
	next.ExpiryHeight, next.Slot, next.SlotVersion = 1100, 4, 5
	h.members.set(next, nil)
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	if len(h.sender.sent) != 2 {
		t.Fatalf("the new window of the same round got no hand-raise: sent %d", len(h.sender.sent))
	}
	hr := h.sender.sent[1]
	if hr.GetVerifyRound() != 2 || hr.GetExpiryHeight() != 1100 || hr.GetMember().GetSlot() != 4 || hr.GetMember().GetSlotVersion() != 5 {
		t.Fatalf("second hand-raise %+v", hr)
	}
	// The same round still holds one place, not two.
	if s := capacity.State(); s.Open != 1 {
		t.Fatalf("capacity %+v, want the round counted once", s)
	}
	// And a duplicate for the new window sends nothing.
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	if len(h.sender.sent) != 2 {
		t.Fatalf("a duplicate for the new window was answered again: sent %d", len(h.sender.sent))
	}
}

// The OPEN_VERIFY for the new window can reach this node before its view of
// the chain shows that window: a closed answer for a round announced again is
// waited on, and the hand-raise goes out once the new window is visible.
func TestPanelHandraiseWaitsForTheNewWindowToBeVisible(t *testing.T) {
	h := newPanelHarness(t)
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	h.members.set(chainclient.VerifierCandidateMemberSnapshot{}, chainclient.ErrVerifierWindowClosed)
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	h.p.Step(context.Background())
	if len(h.sender.sent) != 1 {
		t.Fatalf("sent %d while the chain showed the old window closed", len(h.sender.sent))
	}
	next := panelMember()
	next.ExpiryHeight = 1100
	h.members.set(next, nil)
	h.p.Step(context.Background())
	if len(h.sender.sent) != 2 || h.sender.sent[1].GetExpiryHeight() != 1100 {
		t.Fatalf("the new window got no hand-raise once visible: sent %d", len(h.sender.sent))
	}
}
