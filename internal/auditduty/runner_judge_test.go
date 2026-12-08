package auditduty

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// scriptedJudge stands in for the node's own judge. Each call reports itself
// on started and then does what decide says; a round named in hold waits for
// its release (or its deadline).
type scriptedJudge struct {
	mu      sync.Mutex
	g       *rig
	calls   map[string]int
	budget  map[string]time.Duration
	hold    map[string]chan struct{}
	lanes   map[string]string
	decide  func(key string) (vote string, ok bool, err error)
	started chan string
}

func newScriptedJudge(g *rig) *scriptedJudge {
	return &scriptedJudge{g: g, calls: map[string]int{}, budget: map[string]time.Duration{}, hold: map[string]chan struct{}{},
		lanes: map[string]string{}, started: make(chan string, 16),
		decide: func(string) (string, bool, error) { return VotePass, true, nil }}
}

func (j *scriptedJudge) Lane(a AssignmentFile) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.lanes[roundKey(a.TaskID, a.PanelRound)]
}

func (j *scriptedJudge) Judge(ctx context.Context, a AssignmentFile) (VerdictFile, bool, error) {
	key := roundKey(a.TaskID, a.PanelRound)
	j.mu.Lock()
	j.calls[key]++
	if d, ok := ctx.Deadline(); ok {
		j.budget[key] = time.Until(d)
	}
	hold := j.hold[key]
	j.mu.Unlock()
	j.started <- key
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return VerdictFile{}, false, ctx.Err()
		}
	}
	vote, ok, err := j.decide(key)
	if err != nil || !ok {
		return VerdictFile{}, ok, err
	}
	return j.g.verdict(a.TaskID, a.PanelRound, vote), true, nil
}

func (j *scriptedJudge) count(key string) int {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.calls[key]
}

func (g *rig) withJudge(j Judge, blockInterval time.Duration) {
	g.runner.cfg.Judge, g.runner.cfg.BlockInterval = j, blockInterval
}

func (g *rig) waitJudges() { g.runner.judges.Wait() }

const taskJ = "bb00000000000000000000000000000000000000000000000000000000000000"

// A judge runs off the poll loop under a deadline a few blocks before its
// round's commit deadline, and the verdict it writes is committed at the next
// poll.
func TestRunnerJudgesUnderTheCommitDeadline(t *testing.T) {
	g := newRig(t)
	j := newScriptedJudge(g)
	g.withJudge(j, 2*time.Second)
	g.round(taskA, 2) // assigned 100, commit deadline 150, height 100
	g.step()
	g.waitJudges()
	key := roundKey(taskA, 2)
	if j.count(key) != 1 {
		t.Fatalf("judged %d times", j.count(key))
	}
	if got, want := j.budget[key], (150-100-judgeCommitMarginBlocks)*2*time.Second; got > want || got < want-5*time.Second {
		t.Fatalf("judge budget %v, want %v", got, want)
	}
	g.step()
	if len(g.exits.commits) != 1 {
		t.Fatalf("the verdict the node judged was not committed: %d commits", len(g.exits.commits))
	}
	g.step()
	g.waitJudges()
	if j.count(key) != 1 {
		t.Fatalf("a round with a verdict was judged again (%d calls)", j.count(key))
	}
}

// One lane judges one round at a time, earliest commit deadline first, and a
// long run does not hold up the poll or a round of another lane.
func TestRunnerJudgesOneRoundPerLane(t *testing.T) {
	g := newRig(t)
	j := newScriptedJudge(g)
	g.withJudge(j, time.Second)
	late, early, other := roundKey(taskA, 2), roundKey(taskA, 3), roundKey(taskJ, 2)
	j.lanes[late], j.lanes[early], j.lanes[other] = "speech", "speech", "image"
	release := make(chan struct{})
	j.hold[early] = release
	g.chain.rounds = append(g.chain.rounds,
		fakeRound{task: taskA, round: 2, kind: 1, assigned: 100, deadline: 200, positions: []uint64{5, 9}},
		fakeRound{task: taskA, round: 3, kind: 1, assigned: 100, deadline: 160, positions: []uint64{5, 9}},
		fakeRound{task: taskJ, round: 2, kind: 1, assigned: 100, deadline: 160, positions: []uint64{5, 9}})
	done := make(chan struct{})
	go func() { g.step(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the poll waited for a judge")
	}
	first := map[string]bool{<-j.started: true, <-j.started: true}
	if !first[early] || !first[other] {
		t.Fatalf("first judged %v, want the earlier speech round and the image round", first)
	}
	g.step() // the speech lane is busy: the later round waits
	if j.count(late) != 0 {
		t.Fatal("a second round of a busy lane was judged")
	}
	close(release)
	g.waitJudges()
	g.step() // the lane is free again: the next poll starts the waiting round
	g.waitJudges()
	if j.count(late) != 1 {
		t.Fatalf("the waiting round was judged %d times after the lane freed", j.count(late))
	}
}

// A judge that fails is not run again at every poll: it waits a growing
// delay. A judge that does not handle the round is not asked again.
func TestRunnerBacksOffAFailedJudge(t *testing.T) {
	g := newRig(t)
	j := newScriptedJudge(g)
	g.withJudge(j, time.Second)
	failing, notMine := roundKey(taskA, 2), roundKey(taskJ, 2)
	j.lanes[notMine] = "other"
	j.decide = func(key string) (string, bool, error) {
		if key == notMine {
			return "", false, nil
		}
		return "", false, errors.New("CUDA out of memory")
	}
	g.round(taskA, 2)
	g.round(taskJ, 2)
	g.step()
	g.waitJudges()
	g.step()
	g.waitJudges()
	if j.count(failing) != 1 || j.count(notMine) != 1 {
		t.Fatalf("calls failing %d, not mine %d; want 1 and 1", j.count(failing), j.count(notMine))
	}
	g.clock = g.clock.Add(g.runner.cfg.PollEvery) // the first delay is one poll
	g.step()
	g.waitJudges()
	if j.count(failing) != 2 {
		t.Fatalf("a failed judge was not retried after its delay: %d calls", j.count(failing))
	}
	g.clock = g.clock.Add(g.runner.cfg.PollEvery) // the second delay is two polls
	g.step()
	g.waitJudges()
	if j.count(failing) != 2 {
		t.Fatalf("a failed judge was retried before its delay doubled: %d calls", j.count(failing))
	}
	if j.count(notMine) != 1 {
		t.Fatalf("a round the judge does not handle was asked again: %d calls", j.count(notMine))
	}
	if len(g.exits.commits) != 0 {
		t.Fatal("a round with no verdict was committed")
	}
}

// No judge starts when the commit deadline is too close to commit in time,
// and the block interval is measured from the chain when none is configured.
func TestRunnerJudgeDeadlineFromMeasuredBlocks(t *testing.T) {
	g := newRig(t)
	j := newScriptedJudge(g)
	g.withJudge(j, 0)
	g.runner.heights.observe(90, g.clock.Add(-30*time.Second)) // 10 blocks in 30 s
	g.round(taskA, 2)
	g.step()
	g.waitJudges()
	if got, want := j.budget[roundKey(taskA, 2)], (150-100-judgeCommitMarginBlocks)*3*time.Second; got > want || got < want-5*time.Second {
		t.Fatalf("judge budget %v, want %v (3 s blocks)", got, want)
	}

	h := newRig(t)
	k := newScriptedJudge(h)
	h.withJudge(k, time.Second)
	h.chain.height = 150 - judgeCommitMarginBlocks
	h.round(taskA, 2)
	h.step()
	h.waitJudges()
	if k.count(roundKey(taskA, 2)) != 0 {
		t.Fatal("a judge started with no time left to commit")
	}
}
