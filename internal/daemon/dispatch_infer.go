package daemon

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/tasktrace"
)

// DispatchInferEntry is the ticket-side entry into the existing inference
// executor. It replaces the AssignmentFinalized that S0 retired as the way a
// Worker responsibility is created: every fact comes from the accepted ticket
// and its signed order, none from a Keeper assignment.
type DispatchInferEntry struct {
	TicketHash      layout.StoredHash
	TaskHash        layout.StoredHash
	TaskID          string // lowercase hex
	SessionID       string // lowercase hex
	OrderSequence   uint64
	ModelID         string
	ProfileVersion  uint32
	InputHash       layout.StoredHash
	InputSizeBytes  uint64
	BuilderOperator string
	WorkerAddress   string
	BuilderSetID    string
	BuilderSetHash  []byte
	// ClaimFromHeight is D_ticket: the responsibility's deadline until the
	// record lands (RecordDispatchedInfer moves it to infer_deadline_height).
	ClaimFromHeight uint64
	// RecordedHeight and InferDeadlineHeight are set when the record landed
	// before the input was committed; zero otherwise.
	RecordedHeight      uint64
	InferDeadlineHeight uint64
}

// DispatchInferStarter starts and stops the inference of an accepted ticket,
// and hands it the record once the chain has it. All are idempotent.
type DispatchInferStarter interface {
	StartDispatchedInfer(context.Context, DispatchInferEntry) error
	StopDispatchedInfer(ctx context.Context, taskHash, ticketHash layout.StoredHash) error
	RecordDispatchedInfer(ctx context.Context, taskHash, ticketHash layout.StoredHash, recordedHeight, inferDeadline uint64) error
}

var _ DispatchInferStarter = (*TaskRunner)(nil)

// StartDispatchedInfer admits the responsibility (task/ + infer/ in one
// batch) and wakes the runner. The input is already committed to the evidence
// store under the task hash (TD §5.1), so productionInferExecutor reads it
// locally instead of fetching.
func (r *TaskRunner) StartDispatchedInfer(ctx context.Context, e DispatchInferEntry) error {
	if r == nil || r.cfg.Store == nil {
		return fmt.Errorf("task runner store is required")
	}
	// A repeated start (a redelivered last chunk after a crash) must not
	// re-admit the record: that would reset the stage the runner reached
	// (I5). Another ticket's responsibility for the task is a conflict.
	switch cur, err := layout.GetInferRecord(ctx, r.cfg.Store, e.TaskHash); {
	case err == nil && cur.DispatchTicketHash == e.TicketHash:
		if err := r.cfg.Store.SyncWAL(ctx); err != nil {
			return fmt.Errorf("sync before starting the inference: %w", err)
		}
		r.Wake()
		return nil
	case err == nil:
		return fmt.Errorf("%w: task %s already runs for ticket %s", layout.ErrConflict, e.TaskHash, cur.DispatchTicketHash)
	case !errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("read infer record: %w", err)
	}
	task := layout.TaskRecord{
		SessionID: e.SessionID, OrderSequence: e.OrderSequence, ModelID: e.ModelID, ProfileVersion: e.ProfileVersion,
		InputDigest: e.InputHash, AcceptedInputHash: e.InputHash, InputSizeBytes: e.InputSizeBytes,
		WorkerAddress: e.WorkerAddress, BuilderOperatorAddress: e.BuilderOperator,
		TaskBuilderSetID: e.BuilderSetID, TaskBuilderSetHash: e.BuilderSetHash,
	}
	deadline := e.ClaimFromHeight
	if e.InferDeadlineHeight != 0 {
		deadline = e.InferDeadlineHeight
	}
	infer := layout.InferRecord{
		TaskID: e.TaskID, DispatchTicketHash: e.TicketHash, Stage: layout.StageQueued, DeadlineHeight: deadline,
		WinnerConfirmHeight: e.RecordedHeight, InferDeadlineHeight: e.InferDeadlineHeight,
	}
	if err := layout.InferAssignmentBatch(ctx, r.cfg.Store, e.TaskHash, task, infer); err != nil {
		return fmt.Errorf("admit dispatched infer: %w", err)
	}
	// The runner never starts on an assignment (or an input) that is not
	// durable: a caller that committed them under store.WithDeferredSync gets
	// them synced here, in one WAL sync; for everyone else this is a no-op.
	if err := r.cfg.Store.SyncWAL(ctx); err != nil {
		return fmt.Errorf("sync before starting the inference: %w", err)
	}
	r.Wake()
	return nil
}

// StopDispatchedInfer ends ticketHash's responsibility for taskHash: the
// record and the live view are removed under the runner lock, then the
// running execution, if any, is cancelled; its outcome is dropped
// (applyOutcome finds nothing, or another ticket's record). Idempotent.
// Callers must not hold the runner lock (the Dispatcher never does). It does
// not wait for the executor to return (S6 Q8).
func (r *TaskRunner) StopDispatchedInfer(ctx context.Context, taskHash, ticketHash layout.StoredHash) error {
	if taskHash.IsZero() {
		return nil
	}
	key := codec.Hash(taskHash)
	r.mu.Lock()
	rec, err := layout.GetInferRecord(ctx, r.cfg.Store, taskHash)
	ownedRecord := err == nil && rec.DispatchTicketHash == ticketHash
	switch {
	case ownedRecord:
		if err := layout.DeleteInferRecord(ctx, r.cfg.Store, taskHash); err != nil {
			r.mu.Unlock()
			return err
		}
	case err != nil && !errors.Is(err, store.ErrNotFound):
		r.mu.Unlock()
		return err
	}
	live, ok := r.infer[key]
	ownedLive := ok && live.DispatchTicketHash == codec.Hash(ticketHash)
	if ownedLive {
		delete(r.infer, key)
	}
	if ownedRecord || ownedLive {
		delete(r.recordWaits, key)
	}
	r.mu.Unlock()
	if ownedRecord || ownedLive {
		r.cancelInflight(responsibilityKey{role: "infer", hash: key})
	}
	r.Wake()
	return nil
}

// RecordDispatchedInfer merges the record into the responsibility ticket owns:
// record height, infer_deadline_height and the runner's stop bound, which moves
// from D_ticket to the infer deadline. A responsibility not admitted yet (input
// still being fetched) gets them through DispatchInferEntry instead. It takes
// the runner lock, so the runner's in-memory copy cannot write the old bound
// back; callers must not hold it (the Dispatcher never does).
func (r *TaskRunner) RecordDispatchedInfer(ctx context.Context, taskHash, ticket layout.StoredHash, recordedHeight, inferDeadline uint64) error {
	if r == nil || r.cfg.Store == nil {
		return fmt.Errorf("task runner store is required")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	rec, err := layout.GetInferRecord(ctx, r.cfg.Store, taskHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if rec.DispatchTicketHash != ticket {
		return nil
	}
	merge := layout.InferRecord{
		TaskID: rec.TaskID, DispatchTicketHash: ticket, Stage: rec.Stage, WinnerConfirmHeight: recordedHeight,
		InferDeadlineHeight: inferDeadline, DeadlineHeight: inferDeadline,
	}
	// An infer that finished its output and is waiting for this record (or is
	// paused by a REJECTED notice the record just contradicted) was scheduled
	// to look again after DispatchWaitInterval. The record is what it waits
	// for, so it is due now: the wake below runs it without the rest of the
	// interval. Once per task; a redelivered record changes nothing.
	woken, waiting := r.recordWaits[codec.Hash(taskHash)]
	wake := waiting && !woken && rec.Stage != layout.StageSucceeded && rec.Stage != layout.StageFailed
	if wake {
		merge.RetryAtUnixMilli = time.Now().UnixMilli()
	}
	if err := layout.MergeInfer(ctx, r.cfg.Store, taskHash, merge); err != nil {
		return err
	}
	if t, ok := r.infer[codec.Hash(taskHash)]; ok {
		t.DeadlineHeight, t.WinnerConfirmHeight = inferDeadline, recordedHeight
		if wake {
			t.RetryAtUnixMilli = merge.RetryAtUnixMilli
		}
		r.infer[codec.Hash(taskHash)] = t
	}
	if wake {
		r.recordWaits[codec.Hash(taskHash)] = true
		r.cfg.Trace.Event("dispatch_record_wait_ended",
			tasktrace.Str("task", rec.TaskID), tasktrace.Hash("ticket", codec.Hash(ticket)),
			tasktrace.Uint("recorded_height", recordedHeight), tasktrace.Uint("infer_deadline_height", inferDeadline))
	}
	r.Wake()
	return nil
}
