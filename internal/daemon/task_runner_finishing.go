package daemon

import (
	"context"
	"encoding/hex"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/tasktrace"
)

// Releasing a diffusion order's slot at delivery.
//
// A dispatched image, video or speech order used to keep its dispatch lease
// and its model slot (r.slots) until the receipt path ended: the dispatch
// record landed, the receipt was signed and every Task Builder confirmed the
// upload. With the inline relay the user has the file right after the
// generation, and that tail (3.4 to 5 s on the testnet, one to three blocks
// plus the uploads) was spent with the GPU idle and the handraise at zero free
// slots, so the next order was refused NO_CAPACITY.
//
// With TaskRunnerConfig.HeldDeliveries and MarkDispatchLeaseFinishing set, the
// tail runs off the slot once the output has reached the dispatch Builder
// (worker.Config.OnDelivered: the inline relay accepted it, or the upload to
// the dispatch Builder was confirmed):
//
//   - the lease is marked finishing (Dispatcher.MarkLeaseFinishing): it no
//     longer counts against capacity, so the handraise offers the slot again,
//     and at most a bounded number of leases are finishing at once;
//   - the execution gives back its model slot, and every later attempt of the
//     task (the re-run when the record lands, a retried upload) runs without
//     one, from the delivery held in memory (worker.HeldDeliveries), so it
//     never calls the step checker and never queues behind the next order's
//     generation.
//
// Only a task whose delivery is held is released: an attempt without a model
// slot that does not find its delivery stops (worker.ErrHeldDeliveryGone) and
// the next one takes a slot. Generations therefore never outnumber the model
// slots.
//
// A restart loses the held deliveries and the finishing marks are cleared at
// start (NewDispatchLeasesWithFinishing), but a released task must not go
// back to a slot: the order admitted on the slot it gave back may be in a long
// generation, and the released task would wait behind it past its receipt
// deadline. So the release is noted on disk before the slot is given back
// (HeldDeliveries.MarkReleased, a note without the file), and after a restart
// a task with a note still runs without a model slot: the Worker reads its
// file back from the step checker's store and checks it against the note. A
// task whose note cannot be used loses it and takes a slot, as before. Its
// lease counts against capacity again until it is delivered again.

// inferSlotHooks is what an infer execution's context carries to the
// executor: the delivered hook and whether the attempt runs without a model
// slot.
type inferSlotHooks struct {
	delivered   func()
	withoutSlot bool
}

type inferSlotHooksKey struct{}

func withInferSlotHooks(ctx context.Context, hooks inferSlotHooks) context.Context {
	return context.WithValue(ctx, inferSlotHooksKey{}, hooks)
}

func inferSlotHooksFrom(ctx context.Context) (inferSlotHooks, bool) {
	hooks, ok := ctx.Value(inferSlotHooksKey{}).(inferSlotHooks)
	return hooks, ok
}

type withoutModelSlotKey struct{}

// withoutModelSlot marks an execution context that holds no model slot.
func withoutModelSlot(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutModelSlotKey{}, true)
}

// runsWithoutModelSlot reports whether ctx is an execution's that holds no
// model slot.
func runsWithoutModelSlot(ctx context.Context) bool {
	v, _ := ctx.Value(withoutModelSlotKey{}).(bool)
	return v
}

// execSlot is one running execution's way to be told it may give its model
// slot back (or not wait for one).
type execSlot struct {
	once sync.Once
	free chan struct{}
}

func newExecSlot() *execSlot { return &execSlot{free: make(chan struct{})} }

func (e *execSlot) release() { e.once.Do(func() { close(e.free) }) }

// finishingEnabled reports whether this runner releases slots at delivery.
func (r *TaskRunner) finishingEnabled() bool {
	return r.cfg.HeldDeliveries != nil && r.cfg.MarkDispatchLeaseFinishing != nil
}

// registerExecSlot records the execSlot of the execution that just claimed
// key. releaseInflight forgets it.
func (r *TaskRunner) registerExecSlot(key responsibilityKey) *execSlot {
	es := newExecSlot()
	r.inflightMu.Lock()
	defer r.inflightMu.Unlock()
	if r.execSlots == nil {
		r.execSlots = make(map[responsibilityKey]*execSlot)
	}
	r.execSlots[key] = es
	return es
}

// inferFinishing reports whether the infer responsibility hash, under ticket,
// finishes without a model slot: it was released at delivery and its
// delivery is still held, or it was released by an earlier process (its
// release note is on disk).
func (r *TaskRunner) inferFinishing(hash codec.Hash, taskID string, ticket codec.Hash) bool {
	if !r.finishingEnabled() {
		return false
	}
	r.inflightMu.Lock()
	t, ok := r.finishing[hash]
	r.inflightMu.Unlock()
	if ok && t == ticket && r.cfg.HeldDeliveries.Holds(taskID, ticket) {
		return true
	}
	if !r.cfg.HeldDeliveries.Released(taskID, ticket) {
		return false
	}
	if !ok || t != ticket {
		r.cfg.Trace.Event("infer_resumes_released_without_slot",
			tasktrace.Str("task", taskID), tasktrace.Hash("task_hash", hash), tasktrace.Hash("ticket", ticket))
	}
	return true
}

// inferDelivered is worker.Config.OnDelivered for one infer responsibility:
// its output has reached the dispatch Builder. If its delivery is held and the
// finishing bound allows, its lease is marked finishing and the running
// execution, if any, gives its model slot back. It may run on the inline
// relay's goroutine after the execution ended, and more than once.
func (r *TaskRunner) inferDelivered(hash codec.Hash, taskID string, ticket codec.Hash) {
	if !r.finishingEnabled() || ticket.IsZero() {
		return
	}
	key := responsibilityKey{role: "infer", hash: hash}
	r.inflightMu.Lock()
	t, already := r.finishing[hash]
	already = already && t == ticket
	r.inflightMu.Unlock()
	if !r.cfg.HeldDeliveries.Holds(taskID, ticket) && !r.cfg.HeldDeliveries.Released(taskID, ticket) {
		return // no held delivery: the rest may need the model, the slot stays
	}
	if !already {
		raw, err := hex.DecodeString(taskID)
		if err != nil || len(raw) != 32 {
			return
		}
		keptAtDelivery := func(marked bool, err error) {
			fields := []tasktrace.Field{tasktrace.Str("task", taskID), tasktrace.Hash("task_hash", hash),
				tasktrace.Hash("ticket", ticket), tasktrace.Bool("marked", marked)}
			if err != nil {
				fields = append(fields, tasktrace.Err("error", err))
			}
			r.cfg.Trace.Event("infer_slot_kept_at_delivery", fields...)
		}
		// Noted on disk before the slot is given back, so that a restart
		// finishes the task off the slot too (see the top of this file).
		if err := r.cfg.HeldDeliveries.MarkReleased(taskID, ticket); err != nil {
			keptAtDelivery(false, err)
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		marked, err := r.cfg.MarkDispatchLeaseFinishing(ctx, layout.StoredHash(raw), layout.StoredHash(ticket))
		cancel()
		if err != nil || !marked {
			r.cfg.HeldDeliveries.UnmarkReleased(taskID, ticket)
			keptAtDelivery(marked, err)
			return
		}
		r.inflightMu.Lock()
		if r.finishing == nil {
			r.finishing = make(map[codec.Hash]codec.Hash)
		}
		r.finishing[hash] = ticket
		r.inflightMu.Unlock()
		count, bytes, _ := r.cfg.HeldDeliveries.Usage()
		r.cfg.Trace.Event("infer_slot_released_at_delivery",
			tasktrace.Str("task", taskID), tasktrace.Hash("task_hash", hash), tasktrace.Hash("ticket", ticket),
			tasktrace.Int("held_deliveries", count), tasktrace.Uint("held_bytes", bytes))
	}
	r.inflightMu.Lock()
	es := r.execSlots[key]
	r.inflightMu.Unlock()
	if es != nil {
		es.release()
	}
}

// forgetFinishing drops what releasing hash's slot at delivery kept: the
// finishing entry, the held delivery and its release note. The lease itself goes with the
// task's (releaseDispatchLease, releaseFailedInferLease).
func (r *TaskRunner) forgetFinishing(hash codec.Hash, taskID string) {
	if r.cfg.HeldDeliveries == nil {
		return
	}
	r.inflightMu.Lock()
	delete(r.finishing, hash)
	r.inflightMu.Unlock()
	if taskID != "" {
		r.cfg.HeldDeliveries.Drop(taskID)
	}
}

// sweepFinishing keeps only the held deliveries, release notes and finishing
// entries of live, unfinished infer responsibilities under their current
// ticket. A delivery whose task left by a path that did not drop it would
// otherwise hold memory (and the bound) until restart, and a note would stay
// on disk.
func (r *TaskRunner) sweepFinishing(infer map[codec.Hash]store.InferTask) {
	if r.cfg.HeldDeliveries == nil {
		return
	}
	live := make(map[string]codec.Hash, len(infer))
	hashes := make(map[codec.Hash]codec.Hash, len(infer))
	for hash, task := range infer {
		if task.Stage == "succeeded" || task.Stage == "failed" || task.DispatchTicketHash.IsZero() {
			continue
		}
		live[task.TaskID] = task.DispatchTicketHash
		hashes[hash] = task.DispatchTicketHash
	}
	r.cfg.HeldDeliveries.Retain(func(taskID string, ticket codec.Hash) bool {
		t, ok := live[taskID]
		return ok && t == ticket
	})
	r.inflightMu.Lock()
	for hash, ticket := range r.finishing {
		if t, ok := hashes[hash]; !ok || t != ticket {
			delete(r.finishing, hash)
		}
	}
	r.inflightMu.Unlock()
}
