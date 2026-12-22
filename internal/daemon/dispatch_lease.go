package daemon

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// DispatchLeases is the Worker TaskProfileLease ledger (CD §5.2 W3, §10): one
// lease per accepted, not yet released ticket, never more than capacity. It
// answers H3 (S3's HandraiseLocal.FreeSlots). One ledger per store.
//
// A lease may be finishing (MarkFinishing): its order's output has reached
// the dispatch Builder and what is left of it (the record wait, the receipt,
// the uploads to the other Task Builders) runs from a delivery held in memory,
// without the model. A finishing lease is not counted against capacity, so the
// slot it held is offered again; at most finishingLimit leases are finishing
// at once, and an order that finds the bound full keeps its normal lease, so
// a finishing backlog closes the handraise like a full engine does.
type DispatchLeases struct {
	st             *store.Store
	capacity       uint32
	finishingLimit uint32

	mu        sync.Mutex
	held      uint32
	finishing uint32
}

// NewDispatchLeases counts the leases already held, so a restart resumes
// with the right free slot count. It takes no finishing leases.
func NewDispatchLeases(ctx context.Context, st *store.Store, capacity uint32) (*DispatchLeases, error) {
	return NewDispatchLeasesWithFinishing(ctx, st, capacity, 0)
}

// NewDispatchLeasesWithFinishing is NewDispatchLeases with up to
// finishingLimit finishing leases (0: none, every lease holds a slot until it
// is released, as before). A lease left finishing by an earlier process is
// turned back into a normal one first: the delivery it stood for was held in
// that process's memory. Its task still finishes off the model slot when its
// release note survived (task_runner_finishing.go), and its lease is marked
// finishing again once it is delivered again; until then it counts against
// capacity, as a lease did before release at delivery.
func NewDispatchLeasesWithFinishing(ctx context.Context, st *store.Store, capacity, finishingLimit uint32) (*DispatchLeases, error) {
	if st == nil {
		return nil, errors.New("dispatch leases: store is required")
	}
	if capacity == 0 {
		return nil, errors.New("dispatch leases: capacity must be at least 1")
	}
	if _, err := layout.ClearWorkerLeaseFinishing(ctx, st); err != nil {
		return nil, fmt.Errorf("dispatch leases: clear finishing: %w", err)
	}
	l := &DispatchLeases{st: st, capacity: capacity, finishingLimit: finishingLimit}
	if err := l.recountLocked(ctx); err != nil {
		return nil, fmt.Errorf("dispatch leases: count: %w", err)
	}
	return l, nil
}

// recountLocked reads both counts from the store. Acquire and
// MarkFinishing decide in their own batch from the store, so these counts
// only feed FreeSlots (the handraise); a failed recount leaves the old ones
// until the next change. Caller holds l.mu.
func (l *DispatchLeases) recountLocked(ctx context.Context) error {
	held, finishing, err := layout.CountWorkerLeasesByKind(ctx, l.st)
	if err != nil {
		return err
	}
	l.held, l.finishing = held, finishing
	return nil
}

// recountAfter recounts after a change the store already holds. The change
// stands either way, so a failed recount is not an error of the change.
func (l *DispatchLeases) recountAfter(ctx context.Context) {
	_ = l.recountLocked(context.WithoutCancel(ctx))
}

// MarkFinishing marks the lease ticket holds (on its ticket key, or on
// taskID's key) finishing, if the finishing bound allows: marked reports it is
// finishing after the call. With no finishing bound it does nothing.
func (l *DispatchLeases) MarkFinishing(ctx context.Context, ticket, taskID layout.StoredHash) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.finishingLimit == 0 {
		return false, nil
	}
	marked, err := layout.MarkWorkerLeaseFinishing(ctx, l.st, ticket, taskID, l.finishingLimit)
	if err != nil {
		return false, err
	}
	if marked {
		l.recountAfter(ctx)
	}
	return marked, nil
}

// Finishing is the number of finishing leases and their bound.
func (l *DispatchLeases) Finishing() (finishing, limit uint32) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.finishing, l.finishingLimit
}

// Acquire takes lease if a slot is free; idempotent per ticket.
func (l *DispatchLeases) Acquire(ctx context.Context, lease layout.WorkerLease) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ok, created, err := layout.AcquireWorkerLease(ctx, l.st, lease, l.capacity)
	if err != nil {
		return false, err
	}
	if created {
		l.recountAfter(ctx)
	}
	return ok, nil
}

// Release returns ticket's lease; released reports it was held.
func (l *DispatchLeases) Release(ctx context.Context, ticket layout.StoredHash) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	released, err := layout.ReleaseWorkerLease(ctx, l.st, ticket)
	if err != nil {
		return false, err
	}
	if released {
		l.recountAfter(ctx)
	}
	return released, nil
}

// Rebind moves ticket's lease to (task_id, WORKER) once the record lands; the
// slot count is unchanged.
func (l *DispatchLeases) Rebind(ctx context.Context, ticket, taskID layout.StoredHash) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return layout.RebindWorkerLease(ctx, l.st, ticket, taskID)
}

// ReleaseTask returns a recorded task's (task_id, WORKER) lease; released
// reports it was held.
func (l *DispatchLeases) ReleaseTask(ctx context.Context, taskID layout.StoredHash) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	released, err := layout.ReleaseWorkerTaskLease(ctx, l.st, taskID)
	if err != nil {
		return false, err
	}
	if released {
		l.recountAfter(ctx)
	}
	return released, nil
}

// ReleaseTaskOf returns taskID's (task_id, WORKER) lease only if ticket holds
// it: a lease that moved before its ticket's Recorded write (I2).
func (l *DispatchLeases) ReleaseTaskOf(ctx context.Context, taskID, ticket layout.StoredHash) (bool, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	released, err := layout.ReleaseWorkerTaskLeaseOf(ctx, l.st, taskID, ticket)
	if err != nil {
		return false, err
	}
	if released {
		l.recountAfter(ctx)
	}
	return released, nil
}

// FreeSlots is capacity minus held leases (CD §4.2.0 free_slot_count);
// finishing leases are not held against it. It
// reads only the in-memory count, so it takes no context; WithLeaseSlots adapts
// it to HandraiseLocal.FreeSlots(ctx).
func (l *DispatchLeases) FreeSlots() (uint32, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.held >= l.capacity {
		return 0, true
	}
	return l.capacity - l.held, true
}

// WithLeaseSlots is the lease-backed HandraiseLocal.FreeSlots(ctx) (Q10, Q18):
// H3 comes from the ledger while base still decides readiness, so base not
// ready keeps the offer at zero. It is the StandingHandraiser's Local.
func WithLeaseSlots(base HandraiseLocal, leases *DispatchLeases) HandraiseLocal {
	return leaseSlotsLocal{HandraiseLocal: base, leases: leases}
}

type leaseSlotsLocal struct {
	HandraiseLocal
	leases *DispatchLeases
}

func (l leaseSlotsLocal) FreeSlots(ctx context.Context) (uint32, bool) {
	if _, ok := l.HandraiseLocal.FreeSlots(ctx); !ok {
		return 0, false
	}
	return l.leases.FreeSlots()
}
