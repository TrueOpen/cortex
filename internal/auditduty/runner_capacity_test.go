package auditduty

import (
	"testing"
	"time"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func (g *rig) withCapacity(max int) *PanelCapacity {
	c := NewPanelCapacity(max)
	g.runner.cfg.Capacity = c
	return c
}

// An assigned round counts as an open duty until its commit is sent; at
// capacity a further hand-raise is refused, below it one is admitted.
func TestAssignedRoundsHoldTheCapacityUntilCommitted(t *testing.T) {
	g := newRig(t)
	c := g.withCapacity(1)
	g.round(taskA, 2)
	g.step()
	if s := c.State(); s.Open != 1 || s.Max != 1 {
		t.Fatalf("state %+v, want one open duty", s)
	}
	if ok, open, max := c.Reserve(taskJ, 2); ok || open != 1 || max != 1 {
		t.Fatalf("Reserve at capacity = %v %d/%d, want refused at 1/1", ok, open, max)
	}
	g.write(g.verdict(taskA, 2, VotePass))
	g.step() // committed
	if s := c.State(); s.Open != 0 {
		t.Fatalf("state %+v after the commit, want no open duty", s)
	}
	if ok, _, _ := c.Reserve(taskJ, 2); !ok {
		t.Fatal("a hand-raise below capacity was refused")
	}
}

// A hand-raise counts until the chain settles its round: drawn with this node
// it becomes the assignment (counted once), drawn without it or closed it is
// dropped.
func TestARaisedRoundCountsUntilItsDrawSettles(t *testing.T) {
	g := newRig(t)
	c := g.withCapacity(2)
	if ok, _, _ := c.Reserve(taskJ, 2); !ok {
		t.Fatal("reserve")
	}
	c.Raised(taskJ, 2, 120, 0)
	g.chain.audits = map[string]*taskv1.AnchorAuditState{taskJ: {}} // not drawn yet
	g.step()
	if s := c.State(); s.Open != 1 {
		t.Fatalf("an undrawn hand-raise does not count: %+v", s)
	}
	// Drawn without this node.
	g.chain.audits[taskJ] = &taskv1.AnchorAuditState{PanelRounds: []*taskv1.AnchorPanelRoundState{
		{PanelRound: 2, Members: []string{address(t, 0x51), address(t, 0x52), address(t, 0x53)}}}}
	g.step()
	if s := c.State(); s.Open != 0 {
		t.Fatalf("a round drawn without this node still counts: %+v", s)
	}

	// Drawn with this node: the hand-raise and then the assignment count once.
	c.Reserve(taskA, 2)
	c.Raised(taskA, 2, 120, 0)
	g.chain.audits[taskA] = &taskv1.AnchorAuditState{PanelRounds: []*taskv1.AnchorPanelRoundState{
		{PanelRound: 2, Members: []string{g.operator, address(t, 0x51), address(t, 0x52)}}}}
	g.step()
	if s := c.State(); s.Open != 1 {
		t.Fatalf("a round drawn with this node must still count: %+v", s)
	}
	g.round(taskA, 2)
	g.step()
	if s := c.State(); s.Open != 1 {
		t.Fatalf("the listed round is counted %d times, want once", s.Open)
	}
}

// Rounds of one lane are judged earliest commit deadline first, whatever
// order the chain lists them in.
func TestRunnerJudgesTheEarliestCommitDeadlineFirst(t *testing.T) {
	g := newRig(t)
	j := newScriptedJudge(g)
	g.withJudge(j, time.Second)
	g.chain.rounds = append(g.chain.rounds,
		fakeRound{task: taskA, round: 2, kind: 1, assigned: 100, deadline: 200, positions: []uint64{5, 9}}, // commit 190
		fakeRound{task: taskA, round: 3, kind: 1, assigned: 100, deadline: 160, positions: []uint64{5, 9}}, // commit 150
		fakeRound{task: taskJ, round: 2, kind: 1, assigned: 100, deadline: 180, positions: []uint64{5, 9}}) // commit 170
	var order []string
	for i := 0; i < 3; i++ {
		g.step()
		g.waitJudges()
		order = append(order, <-j.started)
	}
	want := []string{roundKey(taskA, 3), roundKey(taskJ, 2), roundKey(taskA, 2)}
	for i := range want {
		if order[i] != want[i] {
			t.Fatalf("judged %v, want %v", order, want)
		}
	}
}

// claimingJudge is a judge that decides every round itself.
type claimingJudge struct{ *scriptedJudge }

func (claimingJudge) Claims(AssignmentFile) bool { return true }

// A round this node's own judge decides is not started with no time left to
// judge and commit: it is closed in the ledger with the reason, and nothing is
// sent for it.
func TestARoundWithNoTimeToJudgeIsClosedNotJudged(t *testing.T) {
	g := newRig(t)
	j := newScriptedJudge(g)
	g.withJudge(claimingJudge{j}, time.Second)
	g.chain.height = 150 - judgeCommitMarginBlocks
	g.round(taskA, 2)
	g.step()
	g.waitJudges()
	g.step()
	if j.count(roundKey(taskA, 2)) != 0 {
		t.Fatal("a round with no time left was judged")
	}
	if s := g.state(taskA, 2); s.Closed != closedNoJudgeTime {
		t.Fatalf("state %+v, want closed %s", s, closedNoJudgeTime)
	}
	if g.exits.commitCalls != 0 {
		t.Fatal("something was sent for an unjudged round")
	}
}

// A nil capacity admits everything, so a node without the audit capability
// wiring is unchanged.
func TestANilCapacityAdmitsEveryRound(t *testing.T) {
	var c *PanelCapacity
	if ok, _, _ := c.Reserve(taskA, 2); !ok {
		t.Fatal("nil capacity refused")
	}
	c.Raised(taskA, 2, 1, 0)
	c.Release(taskA, 2)
	c.NoteSkipped()
	if s := c.State(); s != (PanelCapacityState{}) {
		t.Fatalf("state %+v", s)
	}
}

// A first panel round that does not form keeps its round number while the
// chain opens new candidate windows for it. A hand-raise counts only until the
// window it was raised in has passed its assignment deadline undrawn; then the
// place frees (audit 3 finding 8). Before that, it still counts.
func TestARaisedRoundFreesItsPlaceWhenItsWindowClosesUndrawn(t *testing.T) {
	g := newRig(t)
	c := g.withCapacity(1)
	if ok, taken, _, _ := c.TryReserve(taskJ, 2); !ok || !taken {
		t.Fatal("reserve")
	}
	c.Raised(taskJ, 2, 105, 108)
	g.chain.audits = map[string]*taskv1.AnchorAuditState{taskJ: {PanelRounds: []*taskv1.AnchorPanelRoundState{{PanelRound: 2}}}}
	g.chain.height = 108
	g.step()
	if s := c.State(); s.Open != 1 {
		t.Fatalf("at the window's assignment deadline the hand-raise must still count: %+v", s)
	}
	g.chain.height = 109
	g.step()
	if s := c.State(); s.Open != 0 {
		t.Fatalf("a hand-raise whose window closed undrawn still counts: %+v", s)
	}
	// Raised again in the next window: a new place is taken, and a failed
	// send of that one may give it back.
	if ok, taken, _, _ := c.TryReserve(taskJ, 2); !ok || !taken {
		t.Fatal("the next window's hand-raise took no new place")
	}
	// A round already counted is admitted without a new place.
	if ok, taken, _, _ := c.TryReserve(taskJ, 2); !ok || taken {
		t.Fatalf("a counted round took a second place: ok %v taken %v", ok, taken)
	}
}

func TestPanelCapacity60PercentVerifyWorkUnitsGate(t *testing.T) {
	c := NewPanelCapacity(8)
	c.SetMaxEpochVerifyCapacityUnits(1000) // 60% cap = 600 work units

	if ok, taken, _, _ := c.TryReserveWorkUnits(taskA, 2, 400); !ok || !taken {
		t.Fatal("expected 400/600 work units admitted")
	}
	if ok, taken, _, _ := c.TryReserveWorkUnits(taskJ, 2, 200); !ok || !taken {
		t.Fatal("expected 600/600 (exact 60%) work units admitted")
	}
	if got := c.InFlightVerifyWorkUnits(); got != 600 {
		t.Fatalf("InFlightVerifyWorkUnits = %d, want 600", got)
	}
	if ok, _, _, _ := c.TryReserveWorkUnits("task-over-60pct", 2, 1); ok {
		t.Fatal("expected 601/1000 (>60%) handraise suppressed")
	}
	c.Release(taskA, 2)
	if ok, taken, _, _ := c.TryReserveWorkUnits("task-after-release", 2, 300); !ok || !taken {
		t.Fatal("expected 300 units admitted after releasing 400 units")
	}
}
