package auditduty

import (
	"context"
	"errors"
	"sync"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// A panel member is drawn only from the nodes that raised their hand for the
// round (ADR-0046 decision 1: a node raises its hand only for tasks it can
// verify within the vote window). The judge runs one round at a time, so a
// node that keeps raising its hand while a queue of drawn rounds waits for it
// takes on work it cannot finish: it misses commit deadlines, and every miss is
// a verifier_miss fault. Not raising a hand is no fault at all, only a lower
// response rate. PanelCapacity is how the node stays honest about that: the
// hand-raiser reserves a place here before it signs a hand-raise and holds
// back while the node's open panel duties are at the configured capacity.
//
// An open panel duty is either
//
//   - a round the chain lists as assigned to this node that still needs this
//     node's judge and commit (no commit sent, not closed), as the Runner saw
//     it at its last poll, or
//   - a hand-raise this node sent whose round is not drawn yet: it may still
//     become an assignment.
//
// The same round is counted once. A hand-raise stops counting when the chain
// lists the round as this node's assignment (it is then counted as one), when
// the audit row shows the round drawn without this node, closed or superseded
// by a later round, or when the audit is gone or final.

// DefaultMaxOpenPanelDuties is verifier.audit.max_open_panel_duties when it
// is unset: the judge runs one round at a time.
const DefaultMaxOpenPanelDuties = 1

// raisedForgetBlocks bounds how long past its hand-raise expiry a raised round
// is counted when the audit row never says what became of it, so a round
// whose draw never happened cannot keep the node silent for ever.
const raisedForgetBlocks = 3600

// PanelCapacity counts this node's open panel duties. It is shared by the
// hand-raiser (internal/daemon PanelHandraiser) and the Runner; a nil
// *PanelCapacity admits every hand-raise.
type PanelCapacity struct {
	mu       sync.Mutex
	max      int
	assigned map[string]bool
	raised   map[string]*raisedRound
	height   uint64
	skipped  uint64
}

type raisedRound struct {
	taskID string
	round  uint32
	expiry uint64 // the hand-raise's expiry_height; 0 while only reserved
}

// NewPanelCapacity returns a tracker that admits at most max open panel duties;
// max <= 0 means DefaultMaxOpenPanelDuties.
func NewPanelCapacity(max int) *PanelCapacity {
	if max <= 0 {
		max = DefaultMaxOpenPanelDuties
	}
	return &PanelCapacity{max: max, assigned: map[string]bool{}, raised: map[string]*raisedRound{}}
}

// PanelCapacityState is what /metrics reports.
type PanelCapacityState struct {
	Open, Max int
	// SkippedHandraises counts the rounds whose hand-raise was held back at
	// capacity, since the process started.
	SkippedHandraises uint64
}

// State reads the current counts.
func (c *PanelCapacity) State() PanelCapacityState {
	if c == nil {
		return PanelCapacityState{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return PanelCapacityState{Open: c.openLocked(), Max: c.max, SkippedHandraises: c.skipped}
}

func (c *PanelCapacity) openLocked() int {
	n := len(c.assigned)
	for key := range c.raised {
		if !c.assigned[key] {
			n++
		}
	}
	return n
}

// Reserve takes a place for a hand-raise of the round before it is signed. ok
// is false, and nothing is reserved, when the node's open panel duties are at
// capacity; open and max are the counts it was decided on. A round already
// counted (reserved, raised or assigned) is admitted again without taking a
// second place.
func (c *PanelCapacity) Reserve(taskID string, round uint32) (ok bool, open, max int) {
	if c == nil {
		return true, 0, 0
	}
	key := roundKey(taskID, round)
	c.mu.Lock()
	defer c.mu.Unlock()
	open = c.openLocked()
	if c.assigned[key] || c.raised[key] != nil {
		return true, open, c.max
	}
	if open >= c.max {
		return false, open, c.max
	}
	c.raised[key] = &raisedRound{taskID: taskID, round: round}
	return true, open + 1, c.max
}

// NoteSkipped counts one round whose hand-raise was held back at capacity.
func (c *PanelCapacity) NoteSkipped() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.skipped++
	c.mu.Unlock()
}

// Release gives back the place of a hand-raise that was not sent.
func (c *PanelCapacity) Release(taskID string, round uint32) {
	if c == nil {
		return
	}
	c.mu.Lock()
	delete(c.raised, roundKey(taskID, round))
	c.mu.Unlock()
}

// Raised records the expiry height of a hand-raise that was sent.
func (c *PanelCapacity) Raised(taskID string, round uint32, expiryHeight uint64) {
	if c == nil {
		return
	}
	key := roundKey(taskID, round)
	c.mu.Lock()
	defer c.mu.Unlock()
	if r := c.raised[key]; r != nil {
		r.expiry = expiryHeight
	} else {
		c.raised[key] = &raisedRound{taskID: taskID, round: round, expiry: expiryHeight}
	}
}

// setAssigned replaces the assigned rounds that still need this node's judge
// and commit with what the Runner saw at height; a raised round the chain now
// lists is counted as assigned from here on.
func (c *PanelCapacity) setAssigned(listed map[string]bool, needWork map[string]bool, height uint64) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.assigned = needWork
	c.height = height
	for key := range listed {
		delete(c.raised, key)
	}
}

// pendingRaises returns the raised rounds waiting for their draw.
func (c *PanelCapacity) pendingRaises() []raisedRound {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]raisedRound, 0, len(c.raised))
	for _, r := range c.raised {
		if r.expiry != 0 { // a bare reservation is the hand-raiser's, not settled yet
			out = append(out, *r)
		}
	}
	return out
}

func (c *PanelCapacity) forget(taskID string, round uint32) {
	c.mu.Lock()
	delete(c.raised, roundKey(taskID, round))
	c.mu.Unlock()
}

// settleRaises drops the hand-raises whose rounds will not become this node's
// assignment, from the audit rows the chain holds.
func (r *Runner) settleRaises(ctx context.Context, height uint64) {
	c := r.cfg.Capacity
	for _, raised := range c.pendingRaises() {
		if drop, why := r.raiseSettled(ctx, raised, height); drop {
			c.forget(raised.taskID, raised.round)
			r.log.Debug("a panel hand-raise no longer counts as an open duty", "task_id", raised.taskID, "panel_round", raised.round, "why", why)
		}
	}
}

func (r *Runner) raiseSettled(ctx context.Context, raised raisedRound, height uint64) (bool, string) {
	if raised.expiry != 0 && height > raised.expiry+raisedForgetBlocks {
		return true, "no draw seen long after the hand-raise expired"
	}
	audit, err := r.cfg.Chain.AnchorAudit(ctx, raised.taskID)
	switch {
	case errors.Is(err, chainclient.ErrNotFound):
		return true, "the audit is gone"
	case err != nil:
		return false, ""
	case audit.GetResultHeight() != 0:
		return true, "the audit is final"
	}
	for _, state := range audit.GetPanelRounds() {
		switch {
		case state.GetPanelRound() > raised.round:
			return true, "a later panel round opened"
		case state.GetPanelRound() != raised.round:
		case state.GetClosedHeight() != 0:
			return true, "the round closed"
		case len(state.GetMembers()) > 0:
			for _, member := range state.GetMembers() {
				if member == r.cfg.Operator {
					return false, "" // drawn: the next poll lists it as an assignment
				}
			}
			return true, "drawn without this node"
		}
	}
	return false, ""
}
