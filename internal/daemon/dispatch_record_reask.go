package daemon

import (
	"context"
	"errors"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// recordReaskDelays space the re-asks after a RECORDED notice (or a committed
// dispatch_recorded event) the chain does not show yet (2026-12-21). The
// Builder learns of the record from its own node and the Worker asks its own;
// when the Worker's node is a block behind, or its query state trails the
// event, the answer was NotFound and the next ask waited for the next
// committed height in sweepRecords: one block (1.3 s on testnet), during
// which a finished image or speech order could not sign its receipt. These
// re-asks cover about 2 s, the next height included; after them the sweep
// goes on as before.
var recordReaskDelays = []time.Duration{
	150 * time.Millisecond, 250 * time.Millisecond, 350 * time.Millisecond,
	500 * time.Millisecond, 750 * time.Millisecond,
}

// recordReaskTimeout bounds one re-ask: the chain read and the apply.
const recordReaskTimeout = 3 * time.Second

// reaskRecord schedules the re-asks for ticket unless they are already
// running. The chain stays the only authority: each re-ask is the same
// QueryDispatchRecord and applyRecord as confirmRecord, only sooner.
func (d *Dispatcher) reaskRecord(ticket layout.StoredHash) {
	d.mu.Lock()
	if d.reasking[ticket] {
		d.mu.Unlock()
		return
	}
	d.reasking[ticket] = true
	d.mu.Unlock()
	d.reaskRecordAfter(ticket, 0)
}

func (d *Dispatcher) reaskRecordAfter(ticket layout.StoredHash, attempt int) {
	if attempt >= len(recordReaskDelays) {
		d.mu.Lock()
		delete(d.reasking, ticket)
		d.mu.Unlock()
		return
	}
	d.afterFunc(recordReaskDelays[attempt], func() {
		if d.reaskRecordOnce(ticket, attempt+1) {
			d.mu.Lock()
			delete(d.reasking, ticket)
			d.mu.Unlock()
			return
		}
		d.reaskRecordAfter(ticket, attempt+1)
	})
}

// reaskRecordOnce asks the chain once for ticket's record and applies it. It
// reports whether nothing is left to ask: the record was applied, the ticket
// moved on, or the answer was a final refusal. The chain is read before the
// work lock is taken, so a slow node never holds offers back; the ticket is
// read again under the lock before anything is applied.
func (d *Dispatcher) reaskRecordOnce(ticket layout.StoredHash, attempt int) bool {
	ctx, cancel := context.WithTimeout(context.Background(), recordReaskTimeout)
	defer cancel()
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if err != nil {
		return errors.Is(err, store.ErrNotFound)
	}
	if !awaitsRecord(rec) {
		return true
	}
	snap, err := d.cfg.Chain.DispatchRecord(ctx, rec.SessionID[:], rec.OrderSequence)
	if err != nil {
		return false // NotFound included: not yet
	}
	if err := d.lock(ctx); err != nil {
		return false
	}
	defer d.unlock()
	rec, err = layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if err != nil {
		return errors.Is(err, store.ErrNotFound)
	}
	if !awaitsRecord(rec) {
		return true
	}
	if err := d.applyRecord(ctx, rec, snap, 0); err != nil {
		if builderclient.IsRetryable(err) {
			return false
		}
		d.cfg.Logger.Warn("dispatch record re-ask refused", "ticket", ticket.String(), "attempt", attempt, "err", err)
		return true
	}
	d.cfg.Logger.Info("dispatch record re-ask applied", "ticket", ticket.String(), "attempt", attempt)
	return true
}

// awaitsRecord: rec is an accepted (or paused) ticket the chain record has
// not been applied to.
func awaitsRecord(rec layout.DispatchRecord) bool {
	return rec.State == layout.DispatchAccepted || rec.State == layout.DispatchPendingClaim
}
