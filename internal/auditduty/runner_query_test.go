package auditduty

import (
	"errors"
	"testing"
	"time"
)

// The rig's round: assigned at 100, vote deadline 160, reveal window 10, so the
// commit deadline is 150. Members are this node, 0x51 and 0x52.

// Every member committed early and the reveal-phase event never reached this
// node: the commit rows show the phase is open, and the node reveals inside it
// instead of waiting for the commit deadline, which here lies after the end of
// the reveal phase (120 + 10 = 130 < 150).
func TestTheRevealPhaseIsReadFromTheMembersCommitRows(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	v := g.verdict(taskA, 2, VoteReject)
	g.write(v)
	g.step()
	commit := g.checkCommit(g.exits.commits[0], v, 150)
	g.chain.commitAt(taskA, 2, g.operator, 101)
	g.chain.commitAt(taskA, 2, address(t, 0x51), 110)
	g.chain.height = 115
	g.step()
	if len(g.exits.results) != 0 {
		t.Fatal("revealed while a member has not committed")
	}
	g.chain.commitAt(taskA, 2, address(t, 0x52), 120)
	g.chain.height = 125
	g.step()
	if len(g.exits.results) != 1 {
		t.Fatalf("results sent: %d", len(g.exits.results))
	}
	g.checkResult(g.exits.results[0], v, commit, 160)
	if s := g.state(taskA, 2); s.Closed != "" {
		t.Fatalf("state: %+v", s)
	}
}

// The reveal phase derived from the commit rows ends at the highest commit
// height plus R; past it the chain takes no result, so nothing is sent and the
// round is closed, although the vote deadline is still ahead.
func TestTheDerivedRevealPhaseEndsTheRound(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	for _, member := range []string{g.operator, address(t, 0x51), address(t, 0x52)} {
		g.chain.commitAt(taskA, 2, member, 110)
	}
	g.chain.height = 121
	g.exits.resultErr = errors.New("node unreachable")
	_ = g.runner.Step(t.Context())
	g.exits.resultErr = nil
	g.chain.height = 122
	g.clock = g.clock.Add(time.Hour)
	g.step()
	if len(g.exits.results) != 0 {
		t.Fatal("a result was sent after the reveal phase ended")
	}
	if s := g.state(taskA, 2); s.Closed != closedRevealMissed {
		t.Fatalf("state: %+v", s)
	}
}

// A commit handed to a relay is confirmed by its commit row on chain, with no
// accepted-commit event, and is not handed to the relay again.
func TestARelayedCommitIsConfirmedByItsCommitRow(t *testing.T) {
	g := newRig(t)
	g.exits.relay = true
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	if len(g.exits.relayed) != 1 {
		t.Fatalf("relayed commits: %d", len(g.exits.relayed))
	}
	g.chain.commitAt(taskA, 2, g.operator, 101)
	g.clock = g.clock.Add(time.Minute)
	g.step()
	if s := g.state(taskA, 2); !s.CommitAccepted {
		t.Fatalf("the commit row did not confirm the commit: %+v", s)
	}
	g.clock = g.clock.Add(time.Minute)
	g.step()
	if len(g.exits.relayed) != 1 {
		t.Fatalf("a commit already on chain was relayed again: %d", len(g.exits.relayed))
	}
}

// A relayed commit that never reached the chain ends the round once the
// commit deadline has passed: the chain's answer is final, and no result is
// sent for a commit the chain does not hold.
func TestARelayedCommitThatNeverLandedEndsAtTheCommitDeadline(t *testing.T) {
	g := newRig(t)
	g.exits.relay = true
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	g.chain.height = 151
	g.clock = g.clock.Add(time.Minute)
	g.step()
	if s := g.state(taskA, 2); s.Closed != closedCommitMissed {
		t.Fatalf("state: %+v", s)
	}
	if len(g.exits.relayedR) != 0 || len(g.exits.relayed) != 1 {
		t.Fatalf("relayed %d commits and %d results", len(g.exits.relayed), len(g.exits.relayedR))
	}
}

// A chain that cannot answer commit reads for panel rounds changes nothing:
// the node keeps to the events and to the commit deadline, as before.
func TestAChainThatCannotReadPanelCommitsKeepsToTheEvents(t *testing.T) {
	g := newRig(t)
	g.chain.commitErr = errors.New("verify_round must be 1 or 2")
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	g.chain.height = 149
	g.step()
	if len(g.exits.results) != 0 {
		t.Fatal("revealed in the commit phase without the chain saying so")
	}
	g.chain.height = 151
	g.step()
	if len(g.exits.results) != 1 {
		t.Fatal("not revealed after the commit deadline")
	}
}

// A round the chain closed takes nothing more from this node.
func TestARoundTheChainClosedEndsHere(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	g.chain.rounds[0].closed = 140
	g.chain.height = 151
	g.step()
	if len(g.exits.results) != 0 {
		t.Fatal("a result was sent for a closed round")
	}
	if s := g.state(taskA, 2); s.Closed != closedByChain {
		t.Fatalf("state: %+v", s)
	}
}

// A ledger written before the reveal window was recorded still derives the
// reveal deadline from its two deadlines.
func TestALedgerWithoutTheRevealWindowDerivesIt(t *testing.T) {
	g := newRig(t)
	g.round(taskA, 2)
	g.write(g.verdict(taskA, 2, VotePass))
	g.step()
	key := roundKey(taskA, 2)
	g.runner.mu.Lock()
	g.runner.ledger.Rounds[key].RevealWindow = 0
	g.runner.mu.Unlock()
	for _, member := range []string{g.operator, address(t, 0x51), address(t, 0x52)} {
		g.chain.commitAt(taskA, 2, member, 155)
	}
	g.chain.height = 145 // the rows are ahead of the poll's height in this test only
	g.step()
	g.runner.mu.Lock()
	got := g.runner.ledger.Rounds[key].RevealDeadline
	g.runner.mu.Unlock()
	if got != 160 {
		t.Fatalf("reveal deadline %d, want min(155+10, 160) = 160", got)
	}
}
