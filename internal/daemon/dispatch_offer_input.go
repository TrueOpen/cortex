package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/dispatchstream"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// The offer-stage input check (wire PHASE1_CONTRACT "Offer-stage input read").
//
// An image, video or speech order is accepted only after its input passed this
// node's input rules: the Builder's pre-dispatch check and this node's (and its
// step checker service's) are separate implementations, and an input the
// Builder took and this node cannot build a request from would otherwise be
// accepted and then fail at generation, leaving the ticket to time out on this
// node. So once every other check passed and the lease is held, the Worker
// asks the Builder for the input with a DispatchInputRequestV1 whose
// dispatch_accept_digest is 32 zero bytes, signed like every input request and
// tied to the ticket out to it. When the input is in and matches the ticket's
// input_hash and size, CheckInput runs on it: a refusal is answered with a
// signed INVALID_TICKET reject (the dispatch Builder's fault, which neither
// the chain nor the Builders count), anything else with the accept. The bytes
// read are kept for the accepted path, which then needs no second transfer.
//
// The check never costs the order its answer: when the Builder does not serve
// the read (a Builder without it refuses it), the input does not arrive, or
// the service cannot answer before OfferInputAnswerMargin is left of the
// window, the offer is accepted as before and the input is checked when the
// request is built.

const (
	// defaultOfferInputAnswerMargin is the default OfferInputAnswerMargin.
	defaultOfferInputAnswerMargin = 300 * time.Millisecond
	// minOfferInputWindow is the least time left for the read and the check;
	// with less the offer is answered at once, as before.
	minOfferInputWindow = 200 * time.Millisecond
	// offerInputFinishTimeout bounds taking the work lock and writing the
	// answer once the check is done.
	offerInputFinishTimeout = 5 * time.Second
	// classDiffusionInputRefused: the order's input breaks this node's input
	// rules or its step checker's; INVALID_TICKET.
	classDiffusionInputRefused = "diffusion_input_refused"
)

// offerStageAcceptDigest is the dispatch_accept_digest of an offer-stage read.
var offerStageAcceptDigest [32]byte

// offerInputCheck is one offer-stage read in flight: the input staged in
// memory, then the check, then the answer. Fields after the first block are
// guarded by Dispatcher.offerMu.
type offerInputCheck struct {
	builder      string
	ticket       *taskv1.DispatchTicketV1
	ticketHash   layout.StoredHash
	nonce        uint64
	registration string
	workUnits    uint64
	taskType     uint32
	taskID       string
	inputHash    [32]byte
	inputSize    uint64
	answerBy     time.Time
	requestedAt  time.Time

	chunks   map[uint32][]byte
	count    uint32
	staged   uint64
	checking bool
	done     bool
	stop     func() bool
	// input is the verified input once the check let the offer be accepted;
	// sendAccept commits it.
	input []byte
}

// offerInputResult is how one check ended.
type offerInputResult struct {
	refusal string // non-empty: reject INVALID_TICKET
	why     string // why the offer is accepted unchecked, for the log
	input   []byte // the verified input
}

// startInlineOfferInputCheck runs the diffusion input check directly over an
// inline_input payload already verified against input_hash and input_size_bytes
// (D3 1-RTT handshake), sparing the extra DispatchInputRequestV1 round trip.
func (d *Dispatcher) startInlineOfferInputCheck(rec layout.DispatchRecord, t *taskv1.DispatchTicketV1,
	o *taskv1.TaskOrderV3, nonce uint64, registration string, inline []byte) (started bool, err error) {
	if d.cfg.OfferInputCheckOff || d.cfg.Diffusion == nil {
		return false, nil
	}
	now := d.cfg.Now()
	answerBy := d.acceptDeadline(rec).Add(-d.cfg.AcceptSignMargin - d.cfg.OfferInputAnswerMargin)
	if !now.Before(answerBy) {
		d.cfg.Logger.Info("inline offer-stage input check skipped: the accept window is too short; accepting with inline input",
			"builder", rec.Builder, "ticket", rec.TicketHash.String(), "left", d.acceptDeadline(rec).Sub(now).String())
		return false, nil
	}
	c := &offerInputCheck{
		builder: rec.Builder, ticket: t, ticketHash: rec.TicketHash, nonce: nonce, registration: registration,
		workUnits: o.GetGenerationParams().GetMaxOutputTokens(), taskType: uint32(o.GetTaskType()),
		taskID: hex.EncodeToString(rec.TaskID[:]), inputHash: rec.InputHash, inputSize: rec.InputSizeBytes,
		answerBy: answerBy, requestedAt: now, checking: true,
	}
	d.offerMu.Lock()
	if old := d.offerChecks[rec.TicketHash]; old != nil && !old.done {
		d.offerMu.Unlock()
		return true, nil
	}
	d.offerChecks[rec.TicketHash] = c
	d.offerMu.Unlock()
	stop := d.afterFunc(answerBy.Sub(now), func() {
		d.finishOfferInputCheck(c, offerInputResult{why: "the inline input was not checked in time", input: bytes.Clone(inline)})
	})
	d.offerMu.Lock()
	c.stop = stop
	d.offerMu.Unlock()
	go d.runOfferInputCheck(c, bytes.Clone(inline))
	return true, nil
}

// putInlineInput stages verified inline_input bytes for sendAccept to commit
// right after enqueueing DispatchAcceptV1.
func (d *Dispatcher) putInlineInput(ticket layout.StoredHash, input []byte) {
	if len(input) == 0 {
		return
	}
	d.offerMu.Lock()
	d.inlineInputs[ticket] = bytes.Clone(input)
	d.offerMu.Unlock()
}

// dropInlineInput clears any unconsumed inline_input staged for ticket.
func (d *Dispatcher) dropInlineInput(ticket layout.StoredHash) {
	d.offerMu.Lock()
	delete(d.inlineInputs, ticket)
	d.offerMu.Unlock()
}

// startOfferInputCheck asks the Builder for the input of the offer the caller
// is about to accept (the caller holds the work lock and the lease). started
// is false when there is no time left for a read: the caller accepts at once.
func (d *Dispatcher) startOfferInputCheck(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord, t *taskv1.DispatchTicketV1,
	o *taskv1.TaskOrderV3, nonce uint64, registration string) (started bool, err error) {
	if d.cfg.OfferInputCheckOff || d.cfg.Diffusion == nil {
		return false, nil
	}
	now := d.cfg.Now()
	answerBy := d.acceptDeadline(rec).Add(-d.cfg.AcceptSignMargin - d.cfg.OfferInputAnswerMargin)
	if !now.Add(minOfferInputWindow).Before(answerBy) {
		d.cfg.Logger.Info("offer-stage input read skipped: the accept window is too short; accepting unchecked",
			"builder", rec.Builder, "ticket", rec.TicketHash.String(), "left", d.acceptDeadline(rec).Sub(now).String())
		return false, nil
	}
	m := &nexusv1.DispatchInputRequestV1{
		TaskId: bytes.Clone(t.GetTaskId()), DispatchTicketHash: bytes.Clone(rec.TicketHash[:]),
		Member: proto.Clone(t.GetTarget()).(*taskv1.CandidateMemberRefV1), ServiceAuthorizationNonce: nonce,
		DispatchAcceptDigest: bytes.Clone(offerStageAcceptDigest[:]),
	}
	if err := dispatchwire.SignInputRequest(ctx, m, d.cfg.Sign); err != nil {
		return false, builderclient.Retryable(err) // the lease stays; the redelivered offer reuses it
	}
	c := &offerInputCheck{
		builder: rec.Builder, ticket: t, ticketHash: rec.TicketHash, nonce: nonce, registration: registration,
		workUnits: o.GetGenerationParams().GetMaxOutputTokens(), taskType: uint32(o.GetTaskType()),
		taskID: hex.EncodeToString(rec.TaskID[:]), inputHash: rec.InputHash, inputSize: rec.InputSizeBytes,
		answerBy: answerBy, requestedAt: now, chunks: map[uint32][]byte{},
	}
	d.offerMu.Lock()
	if old := d.offerChecks[rec.TicketHash]; old != nil && !old.done {
		// A redelivered offer while a read is in flight: that read answers.
		d.offerMu.Unlock()
		return true, nil
	}
	d.offerChecks[rec.TicketHash] = c
	d.offerMu.Unlock()
	if _, err := enq.Enqueue(ctx, dispatchstream.Outgoing{Message: m, ExpiresAtUnixMilli: answerBy.UnixMilli()}); err != nil {
		d.forgetOfferInputCheck(rec.TicketHash, c)
		d.cfg.Logger.Warn("offer-stage input read not sent; accepting unchecked", "builder", rec.Builder, "ticket", rec.TicketHash.String(), "err", err)
		return false, nil
	}
	stop := d.afterFunc(answerBy.Sub(now), func() {
		d.finishOfferInputCheck(c, offerInputResult{why: "the input was not read and checked in time"})
	})
	d.offerMu.Lock()
	c.stop = stop
	d.offerMu.Unlock()
	d.cfg.Logger.Info("offer-stage input read requested", "builder", rec.Builder, "ticket", rec.TicketHash.String(),
		"input_bytes", rec.InputSizeBytes, "answer_by_ms", answerBy.Sub(now).Milliseconds())
	return true, nil
}

// offerInputChunk stages one chunk of an offer-stage read (the caller holds
// the work lock; rec is OFFERED). When every chunk is in, the check runs off
// the stream's goroutine.
func (d *Dispatcher) offerInputChunk(rec layout.DispatchRecord, r *nexusv1.DispatchInputResponseV1) error {
	d.offerMu.Lock()
	defer d.offerMu.Unlock()
	c := d.offerChecks[rec.TicketHash]
	if c == nil || c.done || c.checking {
		d.cfg.Logger.Debug("offer-stage input chunk ignored", "ticket", rec.TicketHash.String())
		return nil
	}
	count, index, chunk := r.GetChunkCount(), r.GetChunkIndex(), r.GetInput()
	switch {
	case !bytes.Equal(r.GetTaskId(), rec.TaskID[:]) || !bytes.Equal(r.GetInputHash(), rec.InputHash[:]) || r.GetInputSizeBytes() != rec.InputSizeBytes:
		return fmt.Errorf("offer-stage input does not match ticket %s", rec.TicketHash)
	case count == 0 || index >= count || count > maxInputChunks || uint64(count) > rec.InputSizeBytes:
		return fmt.Errorf("offer-stage input chunk %d of %d is out of range", index, count)
	case len(chunk) == 0:
		return fmt.Errorf("offer-stage input chunk %d is empty", index)
	case c.count != 0 && count != c.count:
		return fmt.Errorf("offer-stage input chunk count %d after %d", count, c.count)
	}
	c.count = count
	if _, dup := c.chunks[index]; dup {
		return nil
	}
	if c.staged+uint64(len(chunk)) > rec.InputSizeBytes {
		return fmt.Errorf("offer-stage input of ticket %s exceeds input_size_bytes %d", rec.TicketHash, rec.InputSizeBytes)
	}
	c.chunks[index], c.staged = bytes.Clone(chunk), c.staged+uint64(len(chunk))
	if uint32(len(c.chunks)) < count {
		return nil
	}
	input := make([]byte, 0, c.staged)
	for i := uint32(0); i < count; i++ {
		input = append(input, c.chunks[i]...)
	}
	c.chunks, c.checking = nil, true
	go d.runOfferInputCheck(c, input)
	return nil
}

// runOfferInputCheck checks the assembled input and answers the offer.
func (d *Dispatcher) runOfferInputCheck(c *offerInputCheck, input []byte) {
	if uint64(len(input)) != c.inputSize || sha256.Sum256(input) != c.inputHash {
		// The chunks are the Builder's signed answer to this ticket: input it
		// cannot serve for the order's own input_hash would not come right
		// after the accept either.
		d.finishOfferInputCheck(c, offerInputResult{refusal: "the input the Builder served does not match the order's input_hash and input_size_bytes"})
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), max(c.answerBy.Sub(d.cfg.Now()), 0))
	err := d.cfg.Diffusion.CheckInput(ctx, c.registration, c.workUnits, c.taskType, c.taskID, input)
	cancel()
	switch {
	case err == nil:
		d.finishOfferInputCheck(c, offerInputResult{input: input})
	case IsInputRefusal(err):
		d.finishOfferInputCheck(c, offerInputResult{refusal: err.Error()})
	default:
		d.finishOfferInputCheck(c, offerInputResult{why: err.Error(), input: input})
	}
}

// finishOfferInputCheck answers the offer once, by the first of the check and
// its timer: a refusal with an INVALID_TICKET reject, anything else with the
// accept. A ticket answered, revoked or released meanwhile gets nothing.
func (d *Dispatcher) finishOfferInputCheck(c *offerInputCheck, res offerInputResult) {
	d.offerMu.Lock()
	if c.done || d.offerChecks[c.ticketHash] != c {
		d.offerMu.Unlock()
		return
	}
	c.done = true
	if c.stop != nil {
		c.stop()
	}
	if res.refusal == "" {
		c.input = res.input
	}
	d.offerMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), offerInputFinishTimeout)
	defer cancel()
	elapsed := d.cfg.Now().Sub(c.requestedAt).Milliseconds()
	for attempt := 0; ; attempt++ {
		err := d.answerOfferInputCheck(ctx, c, res, elapsed)
		if err == nil || !builderclient.IsRetryable(err) || attempt == 2 || ctx.Err() != nil {
			if err != nil {
				d.cfg.Logger.Warn("offer answer after the offer-stage input check failed", "builder", c.builder, "ticket", c.ticketHash.String(), "err", err)
			}
			break
		}
	}
	// The accept took the input (sendAccept); whatever is left goes.
	d.forgetOfferInputCheck(c.ticketHash, c)
}

func (d *Dispatcher) answerOfferInputCheck(ctx context.Context, c *offerInputCheck, res offerInputResult, elapsed int64) error {
	if err := d.lock(ctx); err != nil {
		return builderclient.Retryable(err)
	}
	defer d.unlock()
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, c.ticketHash)
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("read dispatch record: %w", err))
	}
	if rec.State != layout.DispatchOffered {
		return nil // answered, revoked or released while the input was checked
	}
	enq, ok := d.cfg.Builders[rec.Builder]
	if !ok {
		return fmt.Errorf("Builder %s is not configured", rec.Builder)
	}
	if res.refusal != "" {
		d.cfg.Logger.Info("offer-stage input check refused the order input", "builder", rec.Builder, "ticket", rec.TicketHash.String(),
			"reason", res.refusal, "elapsed_ms", elapsed)
		err := d.reject(ctx, enq, rec, c.ticket, c.nonce, refuse(reasonInvalid, classDiffusionInputRefused, "%s", res.refusal))
		if errors.Is(err, ErrOfferDropped) {
			return nil
		}
		return err
	}
	if res.why != "" {
		d.cfg.Logger.Warn("offer accepted without the offer-stage input check", "builder", rec.Builder, "ticket", rec.TicketHash.String(),
			"why", res.why, "elapsed_ms", elapsed)
	} else {
		d.cfg.Logger.Info("offer-stage input check passed", "builder", rec.Builder, "ticket", rec.TicketHash.String(), "elapsed_ms", elapsed)
	}
	err = d.accept(ctx, enq, rec, c.ticket, c.nonce)
	if errors.Is(err, ErrOfferDropped) {
		return nil
	}
	return err
}

// takeOfferInput hands sendAccept the verified input staged for ticket (either
// inline_input from DispatchOfferV1 or an offer-stage input read), once.
func (d *Dispatcher) takeOfferInput(ticket layout.StoredHash) []byte {
	d.offerMu.Lock()
	defer d.offerMu.Unlock()
	if in, ok := d.inlineInputs[ticket]; ok {
		delete(d.inlineInputs, ticket)
		if len(in) > 0 {
			return in
		}
	}
	c := d.offerChecks[ticket]
	if c == nil || c.input == nil {
		return nil
	}
	input := c.input
	c.input = nil
	return input
}

func (d *Dispatcher) forgetOfferInputCheck(ticket layout.StoredHash, c *offerInputCheck) {
	d.offerMu.Lock()
	defer d.offerMu.Unlock()
	if d.offerChecks[ticket] == c {
		delete(d.offerChecks, ticket)
	}
}
