package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
	"time"
)

// maxInputChunks bounds chunk_count independently of input_size_bytes.
const maxInputChunks = 1 << 16

// HandleInputResponse stages one DispatchInputResponseV1 chunk, deduplicated
// by (ticket, chunk) (CD §7.2 I1a). Staging is bounded by input_size_bytes and
// per chunk, and counted in the same batch as the chunk (C1). When the count
// says every chunk is in, the input is assembled once, checked against
// input_hash, published under the task hash and the inference is started
// (W5, TD §5.1).
func (d *Dispatcher) HandleInputResponse(ctx context.Context, builder string, r *nexusv1.DispatchInputResponseV1) error {
	ticket, ok := hash32(r.GetDispatchTicketHash())
	if !ok {
		return errors.New("dispatch input: dispatch_ticket_hash is not 32 bytes")
	}
	if err := d.verifyRetained(ctx, ticket, builder, r); err != nil {
		return err
	}
	if err := d.lock(ctx); err != nil {
		return err
	}
	defer d.unlock()
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("dispatch input for unknown ticket %s", ticket)
	}
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("read dispatch record: %w", err))
	}
	if rec.Builder != builder {
		return fmt.Errorf("dispatch input for ticket %s from %s, which did not dispatch it", ticket, builder)
	}
	if rec.State == layout.DispatchOffered {
		// An offer-stage read: the input is checked before the accept.
		return d.offerInputChunk(rec, r)
	}
	if !rec.State.HoldsDuty() || rec.InputCommitted {
		d.cfg.Logger.Debug("dispatch input ignored", "ticket", ticket.String(), "state", rec.State, "committed", rec.InputCommitted)
		return nil
	}
	count, index, chunk := r.GetChunkCount(), r.GetChunkIndex(), r.GetInput()
	switch {
	case !bytes.Equal(r.GetTaskId(), rec.TaskID[:]) || !bytes.Equal(r.GetInputHash(), rec.InputHash[:]) || r.GetInputSizeBytes() != rec.InputSizeBytes:
		return fmt.Errorf("dispatch input does not match ticket %s", ticket)
	case count == 0 || index >= count || count > maxInputChunks || uint64(count) > rec.InputSizeBytes:
		return fmt.Errorf("dispatch input chunk %d of %d is out of range", index, count)
	case len(chunk) == 0:
		return fmt.Errorf("dispatch input chunk %d is empty", index)
	}
	rec, _, err = layout.StageDispatchInputChunk(ctx, d.cfg.Store, ticket, index, count, chunk)
	if errors.Is(err, layout.ErrConflict) || errors.Is(err, layout.ErrInputBound) {
		// The staged chunks cannot become this input any more. Forget them
		// so the sweep asks again at once and a fresh, consistent re-send
		// completes, instead of the ticket stalling until D_ticket (N1).
		if _, rerr := layout.ResetDispatchInput(ctx, d.cfg.Store, ticket); rerr != nil {
			return builderclient.Retryable(fmt.Errorf("reset input after a refused chunk: %w", rerr))
		}
		return fmt.Errorf("dispatch input chunk %d of ticket %s refused; staging reset: %w", index, ticket, err)
	}
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("stage input chunk: %w", err))
	}
	if rec.InputChunksReceived < rec.InputChunkCount {
		return nil
	}
	return d.commitInput(ctx, rec)
}

// commitInput assembles, verifies, publishes and starts. Every step is
// idempotent, so a crash anywhere is repaired by a redelivered chunk or the
// sweep's re-request.
func (d *Dispatcher) commitInput(ctx context.Context, rec layout.DispatchRecord) error {
	var input []byte
	var err error
	if rec.InputStagedBytes == rec.InputSizeBytes {
		input, err = layout.AssembleDispatchInput(ctx, d.cfg.Store, rec.TicketHash, rec.InputChunkCount, rec.InputSizeBytes)
		if err != nil {
			return builderclient.Retryable(fmt.Errorf("assemble input: %w", err))
		}
	}
	if input == nil || codec.HashBytes(input) != codec.Hash(rec.InputHash) {
		// TD §5.1: unverified bytes never reach the model. Forget them and
		// let the sweep ask again.
		if _, err := layout.ResetDispatchInput(ctx, d.cfg.Store, rec.TicketHash); err != nil {
			return builderclient.Retryable(fmt.Errorf("reset input: %w", err))
		}
		return fmt.Errorf("input for ticket %s does not match input_hash/input_size_bytes; discarded", rec.TicketHash)
	}
	return d.commitVerifiedInput(ctx, rec, input)
}

// commitVerifiedInput publishes input, already checked against input_hash and
// input_size_bytes, under the task hash and starts the inference.
func (d *Dispatcher) commitVerifiedInput(ctx context.Context, rec layout.DispatchRecord, input []byte) error {
	if err := d.publishInput(ctx, rec, input); err != nil {
		return err
	}
	return d.startCommittedInput(ctx, rec)
}

// publishInput writes the verified input to the evidence store under the
// task hash. It is idempotent (the same bytes under the same task hash) and
// needs no work lock.
func (d *Dispatcher) publishInput(ctx context.Context, rec layout.DispatchRecord, input []byte) error {
	sessionID, taskID := hex.EncodeToString(rec.SessionID[:]), hex.EncodeToString(rec.TaskID[:])
	if _, err := d.cfg.Inputs.Write(ctx, evidence.WriteRequest{
		TaskHash: codec.Hash(rec.TaskHash), SessionID: sessionID, TaskID: taskID,
		Kind: string(layout.ArtifactTaskInput), Data: input,
	}); err != nil {
		return builderclient.Retryable(fmt.Errorf("publish input: %w", err))
	}
	return nil
}

// startCommittedInput admits the inference of rec, whose input is published,
// and records InputCommitted. The caller holds the work lock.
func (d *Dispatcher) startCommittedInput(ctx context.Context, rec layout.DispatchRecord) error {
	so := &taskv1.SignedOrderV2{}
	if err := proto.Unmarshal(rec.SignedOrder, so); err != nil {
		return fmt.Errorf("stored order: %w", err)
	}
	sessionID, taskID := hex.EncodeToString(rec.SessionID[:]), hex.EncodeToString(rec.TaskID[:])
	o := so.GetOrder()
	if err := d.cfg.Infer.StartDispatchedInfer(ctx, DispatchInferEntry{
		TicketHash: rec.TicketHash, TaskHash: rec.TaskHash, TaskID: taskID, SessionID: sessionID,
		OrderSequence: rec.OrderSequence, ModelID: rec.ModelID, ProfileVersion: rec.ProfileVersion,
		InputHash: rec.InputHash, InputSizeBytes: rec.InputSizeBytes, BuilderOperator: rec.Builder,
		WorkerAddress: d.cfg.Operator, BuilderSetID: o.GetBuilderSetId(), BuilderSetHash: bytes.Clone(o.GetBuilderSetHash()),
		ClaimFromHeight: rec.ClaimFromHeight, RecordedHeight: rec.RecordedHeight, InferDeadlineHeight: rec.InferDeadlineHeight,
	}); err != nil {
		if errors.Is(err, layout.ErrConflict) {
			// Another ticket owns this task's responsibility; no redelivery
			// changes that (I6).
			return fmt.Errorf("start inference for ticket %s: %w", rec.TicketHash, err)
		}
		return builderclient.Retryable(fmt.Errorf("start inference: %w", err))
	}
	if _, err := layout.UpdateDispatchDroppingInput(ctx, d.cfg.Store, rec.TicketHash, func(x *layout.DispatchRecord) error {
		x.InputCommitted = true
		return nil
	}); err != nil {
		return builderclient.Retryable(fmt.Errorf("record input committed: %w", err))
	}
	d.forgetDeadline(rec.TicketHash)
	d.cfg.Logger.Info("dispatch input committed; inference started", "ticket", rec.TicketHash.String(), "task_hash", rec.TaskHash.String())
	return nil
}

// inlineInputCommitTimeout bounds one off-loop inline input commit.
const inlineInputCommitTimeout = 30 * time.Second

// inputCommitInFlight reports whether ticket's inline input is being
// committed by commitInlineInputAsync.
func (d *Dispatcher) inputCommitInFlight(ticket layout.StoredHash) bool {
	d.offerMu.Lock()
	defer d.offerMu.Unlock()
	_, ok := d.inputCommits[ticket]
	return ok
}

// commitInlineInputAsync commits the inline input of rec, whose accept is on
// the stream (acceptOnTheWire), on its own goroutine, so the stream loop goes
// on to the next frame. The input's files are written without the work lock
// (idempotent); then, under the work lock, the record is read again and the
// inference is started only if the ticket is still answered by this accept and
// the input not yet committed or requested -- a revoke, supersede or release
// that came in between wins. A failure falls back to asking the Builder for
// the input, as the synchronous path does. While it runs, the sweep and a
// redelivered offer leave the ticket alone (inputCommitInFlight).
func (d *Dispatcher) commitInlineInputAsync(enq DispatchEnqueuer, rec layout.DispatchRecord, input []byte) {
	ticket := rec.TicketHash
	d.offerMu.Lock()
	d.inputCommits[ticket] = struct{}{}
	d.offerMu.Unlock()
	d.inputCommitWG.Add(1)
	go func() {
		defer d.inputCommitWG.Done()
		defer func() {
			d.offerMu.Lock()
			delete(d.inputCommits, ticket)
			d.offerMu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), inlineInputCommitTimeout)
		defer cancel()
		pubErr := d.publishInput(ctx, rec, input)
		if d.beforeInputCommitLock != nil {
			d.beforeInputCommitLock()
		}
		if err := d.lock(ctx); err != nil {
			d.cfg.Logger.Warn("inline input not committed: no work lock", "ticket", ticket.String(), "err", err)
			return
		}
		defer d.unlock()
		cur, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
		if err != nil {
			d.cfg.Logger.Warn("inline input not committed: dispatch record unreadable; the sweep asks for the input", "ticket", ticket.String(), "err", err)
			return
		}
		if cur.InputCommitted || cur.InputRequestSeq != 0 {
			return
		}
		switch cur.State {
		case layout.DispatchAccepted, layout.DispatchPendingClaim, layout.DispatchRecorded:
		default:
			return // revoked, superseded or released meanwhile: nothing starts
		}
		err = pubErr
		if err == nil {
			err = d.startCommittedInput(ctx, cur)
		}
		if err == nil {
			return
		}
		d.cfg.Logger.Warn("input read before the accept not committed; requesting it", "ticket", ticket.String(), "err", err)
		if rerr := d.requestInput(ctx, enq, cur, d.cfg.Now().Add(d.cfg.InputRequestTTL)); rerr != nil {
			d.cfg.Logger.Warn("input request after a failed inline commit not sent; the sweep asks again", "ticket", ticket.String(), "err", rerr)
		}
	}()
}

// waitInputCommits waits for every off-loop inline input commit started so far
// (tests).
func (d *Dispatcher) waitInputCommits() { d.inputCommitWG.Wait() }

// waitInputCommitsFor is waitInputCommits bounded by limit; Run calls it on
// shutdown. It reports whether every commit finished. Each commit is itself
// bounded by inlineInputCommitTimeout.
func (d *Dispatcher) waitInputCommitsFor(limit time.Duration) bool {
	done := make(chan struct{})
	go func() {
		d.inputCommitWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return true
	case <-time.After(limit):
		d.cfg.Logger.Warn("dispatch stopped with inline input commits still running")
		return false
	}
}
