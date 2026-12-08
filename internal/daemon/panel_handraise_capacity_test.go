package daemon

import (
	"context"
	"encoding/hex"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditduty"
)

// At capacity no hand-raise is signed or sent, the round is counted once as
// held back, and it is raised when a place frees while its window is open.
// Below capacity the hand-raise goes out and takes a place.
func TestPanelHandraiseIsHeldBackAtCapacity(t *testing.T) {
	h := newPanelHarness(t)
	capacity := auditduty.NewPanelCapacity(1)
	h.p.cfg.Capacity = capacity
	other := hex.EncodeToString(panelHash(0xc1))
	if ok, _, _ := capacity.Reserve(other, 2); !ok { // an open duty already
		t.Fatal("reserve")
	}
	capacity.Raised(other, 2, 400, 0)
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	h.p.Step(context.Background())
	if len(h.sender.sent) != 0 || len(h.signed) != 0 {
		t.Fatalf("sent %d, signed %d at capacity; want nothing", len(h.sender.sent), len(h.signed))
	}
	if s := capacity.State(); s.Open != 1 || s.SkippedHandraises != 1 {
		t.Fatalf("state %+v, want one open duty and one held-back round", s)
	}
	capacity.Release(other, 2) // drawn without this node: the place frees
	h.p.Step(context.Background())
	if len(h.sender.sent) != 1 {
		t.Fatalf("the held-back round was not raised once a place freed: sent %d", len(h.sender.sent))
	}
	if s := capacity.State(); s.Open != 1 || s.SkippedHandraises != 1 {
		t.Fatalf("state %+v, want the raised round as the one open duty", s)
	}
}

func TestPanelHandraiseBelowCapacityIsSent(t *testing.T) {
	h := newPanelHarness(t)
	capacity := auditduty.NewPanelCapacity(2)
	h.p.cfg.Capacity = capacity
	for _, round := range []uint32{2, 3, 4} {
		if err := h.p.OpenVerify(panelOpenVerify(round)); err != nil {
			t.Fatal(err)
		}
	}
	h.p.Step(context.Background())
	if len(h.sender.sent) != 2 {
		t.Fatalf("sent %d hand-raises with capacity 2, want 2", len(h.sender.sent))
	}
	if s := capacity.State(); s.Open != 2 || s.SkippedHandraises != 1 {
		t.Fatalf("state %+v", s)
	}
}

// A hand-raise that could not be sent gives its place back.
func TestPanelHandraiseFailedSendReleasesItsPlace(t *testing.T) {
	h := newPanelHarness(t)
	capacity := auditduty.NewPanelCapacity(1)
	h.p.cfg.Capacity = capacity
	h.sender.err = context.DeadlineExceeded
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	if s := capacity.State(); s.Open != 0 {
		t.Fatalf("state %+v after a failed send, want no open duty", s)
	}
}

// Raising a hand again in a new window of a round whose earlier hand-raise
// still holds its place takes no new place, so a failed send gives nothing
// back: the earlier hand-raise keeps counting (audit 3 finding 13).
func TestPanelHandraiseFailedReRaiseKeepsTheEarlierPlace(t *testing.T) {
	h := newPanelHarness(t)
	capacity := auditduty.NewPanelCapacity(1)
	h.p.cfg.Capacity = capacity
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	if len(h.sender.sent) != 1 {
		t.Fatalf("first window: sent %d", len(h.sender.sent))
	}
	// The round could not form; the chain opened a new window for it and the
	// Builder announced it again. The send fails this time.
	next := panelMember()
	next.SlotVersion, next.ExpiryHeight, next.AssignmentDeadlineHeight = 4, 700, 720
	h.members.set(next, nil)
	h.sender.err = context.DeadlineExceeded
	if err := h.p.OpenVerify(panelOpenVerify(2)); err != nil {
		t.Fatal(err)
	}
	h.p.Step(context.Background())
	if s := capacity.State(); s.Open != 1 {
		t.Fatalf("state %+v after a failed re-raise, want the earlier hand-raise still counted", s)
	}
	other := hex.EncodeToString(panelHash(0xc1))
	if ok, _, _ := capacity.Reserve(other, 2); ok {
		t.Fatal("a second round was admitted at capacity after a failed re-raise")
	}
}
