package v1verify

import (
	"context"
	"crypto/sha256"
	"testing"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// I5 item 2: the covering reference Verifiers submit one after another in a
// per-task order, so only the first verdict is sent while the task is with
// the reference group.
func TestI5ReferenceSubmitHeightOrder(t *testing.T) {
	id := sha256.Sum256([]byte("task"))
	refs := []string{addr(t, 0x71), addr(t, 0x72), addr(t, 0x73)}
	ranks := map[uint64]string{}
	for _, me := range refs {
		at := ReferenceSubmitHeight(refs, id, me, 100, 100, 600, 3, 3, 3)
		if (at-100)%3 != 0 || at > 106 {
			t.Fatalf("%s submits at %d", me, at)
		}
		if other, dup := ranks[at]; dup {
			t.Fatalf("%s and %s share the height %d", me, other, at)
		}
		ranks[at] = me
	}
	if len(ranks) != 3 || ranks[100] == "" {
		t.Fatalf("ranks %v: one Verifier must go at once", ranks)
	}
	// The order is the task's: another task orders the same group otherwise
	// for at least one of a few tasks (nobody is always first).
	first := map[string]bool{}
	for i := 0; i < 16; i++ {
		other := sha256.Sum256([]byte{byte(i)})
		for _, me := range refs {
			if ReferenceSubmitHeight(refs, other, me, 100, 100, 600, 3, 3, 3) == 100 {
				first[me] = true
			}
		}
	}
	if len(first) < 2 {
		t.Fatalf("the same Verifier goes first on every task: %v", first)
	}
	// Duplicates and an unlisted self do not shift the order.
	if a, b := ReferenceSubmitHeight(append(refs, refs...), id, refs[1], 100, 100, 600, 3, 3, 3), ReferenceSubmitHeight(refs, id, refs[1], 100, 100, 600, 3, 3, 3); a != b {
		t.Fatalf("duplicates moved the turn: %d vs %d", a, b)
	}
	// Never past the deadline less the margin, never before ready; 0 stagger is the default.
	for _, me := range refs {
		if at := ReferenceSubmitHeight(refs, id, me, 100, 100, 104, 3, 3, 3); at > 101 || at < 100 {
			t.Fatalf("near deadline: %d", at)
		}
		if at := ReferenceSubmitHeight(refs, id, me, 100, 100, 600, 0, 3, 3); (at-100)%DefaultReferenceStaggerBlocks != 0 {
			t.Fatalf("default stagger: %d", at)
		}
	}
}

// A reference Verifier whose turn has not come waits, and closes without a
// verdict once the first one has concluded the task.
func TestI5ReferenceLaterTurnWaitsAndClosesWithoutAVerdict(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{Reference: true})
	refs := i5RefsWhereMeIsSecond(t, f)
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.AwaitingReferenceArb = true
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = refs
	})
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.step()
	r := f.record()
	if r.Sample == nil || r.ReferenceReadyHeight != 110 || len(f.tx.refs) != 0 {
		t.Fatalf("the sample is computed and the verdict waits for its turn: ready %d refs %d", r.ReferenceReadyHeight, len(f.tx.refs))
	}
	// The first reference Verifier concluded the task before this node's turn.
	f.chain.set(func(c *fakeChain) {
		c.height = 112
		c.view.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_CLOSED
	})
	f.step()
	f.chain.set(func(c *fakeChain) { c.height = 130 })
	f.step()
	if r := f.record(); r.Stage != StageClosed || len(f.tx.refs) != 0 {
		t.Fatalf("closed without a verdict: stage %s refs %d", r.Stage, len(f.tx.refs))
	}
}

// A reference Verifier whose turn comes while the task is still with the
// reference group (the earlier ones are down) submits then.
func TestI5ReferenceLaterTurnCoversAnAbsentFirst(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{Reference: true})
	refs := i5RefsWhereMeIsSecond(t, f)
	at := ReferenceSubmitHeight(refs, f.taskID, f.me, 110, 0, 250, 3, 40, 10)
	if at != 113 {
		t.Fatalf("second turn at %d", at)
	}
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = refs
	})
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.step()
	f.chain.set(func(c *fakeChain) { c.height = 112 })
	f.step()
	if len(f.tx.refs) != 0 {
		t.Fatal("sent before its turn")
	}
	f.chain.set(func(c *fakeChain) { c.height = 113 })
	f.step()
	if len(f.tx.refs) != 1 || f.record().Stage != StageReferenceSubmitted {
		t.Fatalf("the second turn submits: %d", len(f.tx.refs))
	}
}

// The recompute is followed by a fresh view: a task concluded meanwhile gets
// no verdict even from the first in turn.
func TestI5ReferenceFreshViewAfterRecompute(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{Reference: true})
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = []string{f.me}
	})
	f.compute.onCompute = func() {
		f.chain.set(func(c *fakeChain) {
			c.height = 115
			c.view.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
		})
	}
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.step()
	if r := f.record(); r.Stage != StageClosed || len(f.tx.refs) != 0 {
		t.Fatalf("a verdict on a concluded task: stage %s refs %d", r.Stage, len(f.tx.refs))
	}
}

// i5RefsWhereMeIsSecond is a two-member reference group in which f.me's turn
// on f's task is the second.
func i5RefsWhereMeIsSecond(t *testing.T, f *fixture) []string {
	t.Helper()
	for b := byte(0x70); b < 0xF0; b++ {
		refs := []string{f.me, addr(t, b)}
		if ReferenceSubmitHeight(refs, f.taskID, f.me, 110, 0, 250, 3, 40, 10) > 110 {
			return refs
		}
	}
	t.Fatal("no reference Verifier ranks before this node")
	return nil
}

// The turns also count from the chain's reference request: a Verifier whose
// sample is ready early still waits rank x turn blocks from the request, so a
// slower one ahead of it has room to recompute.
func TestI5ReferenceTurnsCountFromTheRequest(t *testing.T) {
	id := sha256.Sum256([]byte("task"))
	refs := []string{addr(t, 0x71), addr(t, 0x72), addr(t, 0x73)}
	got := map[uint64]bool{}
	for _, me := range refs {
		// ready at the request: rank r goes at 200 + 8r (turns), not 200 + 3r.
		got[ReferenceSubmitHeight(refs, id, me, 200, 200, 650, 3, 8, 3)] = true
	}
	if !got[200] || !got[208] || !got[216] {
		t.Fatalf("turns %v, want 200, 208, 216", got)
	}
	for _, me := range refs {
		// ready late: rank r goes 3r after its own ready height.
		if at := ReferenceSubmitHeight(refs, id, me, 230, 200, 650, 3, 8, 3); at != 230 && at != 233 && at != 236 {
			t.Fatalf("late ready: %d", at)
		}
	}
}

// The verdict waits for the signer's lock behind this node's other
// transactions; the task concluded meanwhile, so the last check (under the
// lock, right before signing) sends nothing and closes the record.
func TestI5ReferenceLastCheckUnderTheSignerLock(t *testing.T) {
	f := newFixture(t)
	f.engine = f.newEngine(Config{Reference: true})
	f.chain.set(func(c *fakeChain) {
		c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_REFERENCE
		c.view.Panel.ReferenceArbDeadlineHeight = 250
		c.view.ReferenceVerifiers = []string{f.me}
	})
	f.tx.beforeRef = func() {
		f.chain.set(func(c *fakeChain) {
			c.height = 131
			c.view.Conclusion = taskv1.AuditConclusionV1_AUDIT_CONCLUSION_V1_PASS
			c.view.Panel.Stage = taskv1.V1PanelStageV1_V1_PANEL_STAGE_V1_CLOSED
		})
	}
	if err := f.engine.Track(context.Background(), f.taskHex, RoleReference, 110, 0); err != nil {
		t.Fatal(err)
	}
	f.step()
	if r := f.record(); r.Stage != StageClosed || len(f.tx.refs) != 0 {
		t.Fatalf("a verdict signed on a concluded task: stage %s refs %d", r.Stage, len(f.tx.refs))
	}
}
