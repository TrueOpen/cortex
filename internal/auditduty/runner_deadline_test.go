package auditduty

import (
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/txclient"
)

// The poll read the height before the round's verdict was taken, and the
// chain moved past the commit deadline before the commit was signed: the
// height is read again before signing, so the commit is not sent and the
// round is closed, instead of a transaction the chain refuses for its timeout
// height.
func TestACommitIsNotSentOnAStaleHeight(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2) // commit deadline 150
	g.write(g.verdict(taskA, 2, VotePass))
	g.chain.height, g.chain.later = 151, []uint64{140}
	g.step()
	if g.exits.commitCalls != 0 {
		t.Fatalf("a commit past its deadline was handed to the exit %d times", g.exits.commitCalls)
	}
	if s := g.state(taskA, 2); s.Closed != closedCommitMissed {
		t.Fatalf("state %+v, want closed %s", s, closedCommitMissed)
	}
}

// A commit the chain refused for its timeout height (the broadcaster returns
// a DeadlinePassedError) closes the round at once; it is never sent again.
func TestACommitPastItsTimeoutHeightClosesTheRound(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.chain.height = 140
	g.exits.commitErr = &txclient.DeadlinePassedError{TaskID: taskA, Kind: txclient.MsgSubmitVerifyCommit,
		DeadlineHeight: 150, WindowCloseHeight: 150, Height: 151, TxHash: "B38AA621"}
	g.step()
	for i := 0; i < 3; i++ {
		g.clock = g.clock.Add(time.Hour)
		g.step()
	}
	if g.exits.commitCalls != 1 {
		t.Fatalf("the refused commit was handed to the exit %d times, want once", g.exits.commitCalls)
	}
	if s := g.state(taskA, 2); s.Closed != closedCommitExpired || s.CommitSent {
		t.Fatalf("state %+v, want closed %s", s, closedCommitExpired)
	}
}

// The same for a result past the reveal deadline.
func TestAResultPastItsTimeoutHeightClosesTheRound(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.chain.height = 140
	g.step() // committed
	g.chain.height = 155
	g.exits.resultErr = &txclient.DeadlinePassedError{TaskID: taskA, Kind: txclient.MsgSubmitVerifyResult,
		DeadlineHeight: 160, WindowCloseHeight: 160, Height: 161}
	g.step()
	g.clock = g.clock.Add(time.Hour)
	g.step()
	if g.exits.resultCalls != 1 {
		t.Fatalf("the refused result was handed to the exit %d times, want once", g.exits.resultCalls)
	}
	if s := g.state(taskA, 2); s.Closed != closedRevealExpired {
		t.Fatalf("state %+v, want closed %s", s, closedRevealExpired)
	}
}
