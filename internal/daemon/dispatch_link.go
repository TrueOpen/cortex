package daemon

import (
	"context"
	"sync/atomic"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// DispatchLink lets the TaskRunner, built before the Dispatcher and the
// OmissionWatcher that take it as their Infer, reach them: TaskRunnerConfig
// takes the link (DispatchRecords, DispatchEvents, ReleaseDispatchLease) and
// Bind attaches the plane before any runner or poller starts. Unbound, every
// call but StoreReceipt is retryable.
type DispatchLink struct{ plane atomic.Pointer[DispatchPlane] }

func NewDispatchLink() *DispatchLink { return &DispatchLink{} }

// Bind attaches the plane; call it before any runner or poller starts.
func (l *DispatchLink) Bind(p *DispatchPlane) { l.plane.Store(p) }

func (l *DispatchLink) bound() (*DispatchPlane, error) {
	if p := l.plane.Load(); p != nil {
		return p, nil
	}
	return nil, chainclient.Retryable(builderclient.Retryable(errPlaneNotBound))
}

func (l *DispatchLink) ObserveDispatchRecorded(ctx context.Context, f DispatchRecordedFact) error {
	p, err := l.bound()
	if err != nil {
		return err
	}
	return p.records.ObserveDispatchRecorded(ctx, f)
}

func (l *DispatchLink) ObserveDispatchEvent(ctx context.Context, f DispatchEventFact) error {
	p, err := l.bound()
	if err != nil {
		return err
	}
	return p.events.ObserveDispatchEvent(ctx, f)
}

// ReleaseTaskLease is TaskRunnerConfig.ReleaseDispatchLease (S5); it takes
// no runner lock.
func (l *DispatchLink) ReleaseTaskLease(ctx context.Context, taskID layout.StoredHash) error {
	p, err := l.bound()
	if err != nil {
		return err
	}
	return p.dispatcher.ReleaseTaskLease(ctx, taskID)
}

// ReleaseFailedInferLease is TaskRunnerConfig.ReleaseFailedInferLease; it
// takes no runner lock.
func (l *DispatchLink) ReleaseFailedInferLease(ctx context.Context, taskID, ticket layout.StoredHash) error {
	p, err := l.bound()
	if err != nil {
		return err
	}
	return p.dispatcher.ReleaseFailedInferLease(ctx, taskID, ticket)
}

// StoreReceipt is TaskRunnerConfig.StoreDispatchReceipt. Unlike the other
// calls it does not fail unbound: the receipt of finished work is then stored
// directly. No plane means no release of room either, so what the task holds
// stays with it.
func (l *DispatchLink) StoreReceipt(ctx context.Context, ticket layout.StoredHash, store func() error) error {
	p := l.plane.Load()
	if p == nil {
		return store()
	}
	return p.dispatcher.StoreReceipt(ctx, ticket, store)
}

var (
	_ DispatchRecordObserver = (*DispatchLink)(nil)
	_ DispatchEventObserver  = (*DispatchLink)(nil)
)

// MarkLeaseFinishing is TaskRunnerConfig.MarkDispatchLeaseFinishing; it takes
// no runner lock.
func (l *DispatchLink) MarkLeaseFinishing(ctx context.Context, taskID, ticket layout.StoredHash) (bool, error) {
	p, err := l.bound()
	if err != nil {
		return false, err
	}
	return p.dispatcher.MarkLeaseFinishing(ctx, taskID, ticket)
}
