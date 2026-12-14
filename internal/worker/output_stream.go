package worker

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/tasktrace"
)

const OutputStreamFramePrefix = "worker-output-frame:"
const OutputStreamFinKind = "worker-output-fin"

// OutputStreamStartedPrefix and OutputStreamAbortedPrefix name the two halves
// of the per-attempt signing guard used while frames are persisted
// asynchronously. The evidence store is write-once per kind, so each
// generation attempt takes the next free attempt number and the two records of
// one attempt share it.
const OutputStreamStartedPrefix = "worker-output-stream-started:"
const OutputStreamAbortedPrefix = "worker-output-stream-aborted:"

// legacyOutputStreamStartedKind is the unnumbered marker an earlier revision of
// this branch wrote. It has no abort counterpart, so it always reads as an
// attempt that may have signed.
const legacyOutputStreamStartedKind = "worker-output-stream-started"

// OutputStreamStartedKind is the "this attempt may sign frames" marker of one
// generation attempt.
func OutputStreamStartedKind(attempt uint64) string {
	return fmt.Sprintf("%s%06d", OutputStreamStartedPrefix, attempt)
}

// OutputStreamAbortedKind is the "this attempt ended without ever obtaining a
// frame signature" record that pairs with OutputStreamStartedKind(attempt).
func OutputStreamAbortedKind(attempt uint64) string {
	return fmt.Sprintf("%s%06d", OutputStreamAbortedPrefix, attempt)
}

// outputStreamStartedMarker is written durably (fsync) concurrently with the
// generation request, and the first frame is not signed until that write has
// succeeded. A started marker without its abort record therefore means: this
// Worker may have signed and emitted frames under (TaskHash,
// DispatchTicketHash) that never reached the frame journal, so
// newOutputRecorder refuses to regenerate and sign a conflicting prefix.
//
// Nonce makes the record unique to one recorder. Two attempts that picked the
// same attempt number cannot both own it: the store binds a kind to its first
// content, the second write fails, and an attempt whose marker write failed
// neither signs nor writes an abort record.
type outputStreamStartedMarker struct {
	TaskHash           codec.Hash `json:"task_hash"`
	DispatchTicketHash codec.Hash `json:"dispatch_ticket_hash"`
	Attempt            uint64     `json:"attempt"`
	Nonce              string     `json:"nonce"`
}

// outputStreamAbortedRecord pairs with the started marker of the same attempt
// and nonce. It is written only by the recorder that owns that marker, and only
// after it has sealed itself against signing with no frame signature ever
// obtained.
type outputStreamAbortedRecord struct {
	TaskHash           codec.Hash `json:"task_hash"`
	DispatchTicketHash codec.Hash `json:"dispatch_ticket_hash"`
	Attempt            uint64     `json:"attempt"`
	Nonce              string     `json:"nonce"`
}

func OutputStreamFrameKind(seq uint64) string {
	return fmt.Sprintf("%s%020d", OutputStreamFramePrefix, seq)
}

// maxFrameRampBytes is where the ramp below stops, and from there on it is the
// minimum size of every frame but the last. It is a protocol constant rather
// than a chain parameter because the chain carries the other end of the ramp,
// and both ends have to be stated somewhere for three implementations to agree
// on the same frame boundaries.
const maxFrameRampBytes = 256

// minFrameBytes is the smallest frame this node may commit at seq. The chain
// parameter min_output_stream_frame_bytes is the minimum of frame 0 rather than
// of every frame: a reader sees the start of an answer after a fraction of the
// generation a flat floor would have required, while the minimum doubles per
// frame until it reaches maxFrameRampBytes, where ADR-0017's floor against
// micro-frame inflation governs the bulk of the stream. The last frame keeps
// its separate exemption and never consults this.
func minFrameBytes(floor uint32, seq uint64) uint64 {
	minimum := uint64(floor)
	// The ramp only ever climbs to the cap. A chain carrying a floor at or above
	// it is asking for frames at least that large, and lowering them to the cap
	// would emit frames the Builder is entitled to reject.
	if minimum >= maxFrameRampBytes {
		return minimum
	}
	// seq is bounded only by max_output_mmr_leaves, so it reaches far past the
	// point the ramp flattens. Any floor of at least one byte is at the cap
	// within the cap's bit width, which keeps the shift below from overflowing.
	if seq >= uint64(bits.Len64(maxFrameRampBytes)) {
		return maxFrameRampBytes
	}
	return min(minimum<<seq, maxFrameRampBytes)
}

type outputStreamRecorder struct {
	w            *Worker
	ctx          context.Context
	event        chainclient.AssignmentFinalized
	taskHash     codec.Hash
	mmr          *codec.MMR
	stream       builderclient.TaskOutputStream
	frames       []builderclient.OutputChunk
	pending      []byte
	total        uint64
	tokens       uint64 // generated tokens observed so far; stamped on every frame (CD W11, C2)
	err          error
	deferredErr  error
	transportErr error

	// inferStartedAt is set immediately before the generation request leaves for
	// the engine, so the two latencies an operator asks about are measured from
	// the same instant: the engine's first delta, and the first signed frame this
	// node puts on the wire. They are not the same number -- a frame is held back
	// until it reaches min_output_stream_frame_bytes -- and only the second one is
	// what a waiting reader actually sees.
	inferStartedAt time.Time
	// prepareStartedAt is the other baseline the two first-output milestones
	// publish. inferStartedAt deliberately excludes the preparation above, so a
	// reader with only that number attributes the whole preparation to the
	// engine -- and infer_completed publishes a field of the same name measured
	// from before it. Carrying both ends the ambiguity in the line itself.
	prepareStartedAt time.Time
	firstDeltaAt     time.Time
	firstFrameTraced bool

	// The fields below order a stream opened while the model generates (see
	// openStreamConcurrently) against the frames emit signs meanwhile.
	// streamMu guards stream, transportErr, openPending and the frames slice
	// whenever an open is pending; emit holds it across the frame append and
	// the send, and the opener holds it while it replays the frames already
	// signed, so every frame reaches the stream exactly once, in seq order.
	streamMu sync.Mutex
	// openPending is true while the concurrent open has not landed. Frames
	// signed meanwhile are kept in frames (queued for background batch
	// persistence when asyncPersistence is true, or persisted synchronously
	// before append when false); the opener sends them when the stream is up.
	openPending bool
	// openDone is closed when the concurrent open has landed; nil when the
	// stream was opened before generation.
	openDone chan struct{}
	// cancelOpen cancels the context the concurrent stream was opened under.
	// The stream lives as long as that context, so it is cancelled only when
	// the stream is released (release, or Worker.closeOutputStream once the
	// stream was handed over).
	cancelOpen context.CancelFunc

	// Background batch persistence state (active when asyncPersistence is true).
	// Signed frames are sent on the output stream immediately and queued here for
	// asynchronous batched disk writes; any persistence error immediately halts
	// subsequent outbound frame emission, and finish() / receipt barriers block
	// on stopPersistence/flushPersistence so no Fin or InferReceipt ever leaves
	// the Worker with unpersisted frames.
	asyncPersistence bool
	persistMu        sync.Mutex
	persistCond      *sync.Cond
	persistQueue     []builderclient.OutputChunk
	persistEnqueued  uint64
	persistFlushed   uint64
	durableFrames    int
	persistErr       error
	persistStop      bool
	persistDone      chan struct{}

	// Signing guard of a fresh attempt under asynchronous persistence (see
	// outputStreamStartedMarker). startDone is nil when this recorder wrote no
	// marker: a resumed generation, or synchronous persistence, where every
	// frame is journaled before it is sent and the journal itself is the guard.
	// startErr is the marker write's result and is read only after startDone is
	// closed.
	startAttempt uint64
	startNonce   string
	startDone    chan struct{}
	startErr     error
	// gateMu orders frame signing against the clean abort. signing counts sign
	// calls in flight, signed latches once any frame signature was obtained,
	// and sealed latches once the attempt ended with neither: a sealed recorder
	// never signs, which is what entitles it to write the abort record.
	gateMu  sync.Mutex
	signing int
	signed  bool
	sealed  bool
}

type deferredFrameError struct{ err error }

func (e deferredFrameError) Error() string { return e.err.Error() }
func (e deferredFrameError) Unwrap() error { return e.err }

// Retain the completed model response before fetching artifacts so a transient
// artifact failure can resume the same signed generation. UnsavedFrames retains
// any signed frames already sent on the wire whose background disk batch failed
// transiently before finish, so recovery persists the exact original signatures
// rather than re-signing a different ECDSA nonce or re-chunking.
type completedModelInference struct {
	RequestDigest codec.Hash
	TaskHash      codec.Hash
	Response      modelservice.InferResponse
	FrameCount    uint64
	Pending       []byte
	ObservedBytes uint64
	UnsavedFrames []builderclient.OutputChunk `json:"UnsavedFrames,omitempty"`
}

// signedOutputFin is journaled before the network Fin is sent. Signers are not
// required to use deterministic ECDSA, so recomputing a valid signature after
// a disconnect would not preserve the original frame bytes.
type signedOutputFin struct {
	TaskHash        codec.Hash
	FinalSeq        uint64
	OutputMMRRoot   codec.Hash
	FinishReason    nodewire.FinishReasonV1
	WorkerSignature []byte
}

func (w *Worker) resumeOutputRecorder(ctx context.Context, event chainclient.AssignmentFinalized, saved completedModelInference) (*outputStreamRecorder, error) {
	if w.cfg.StreamLimits == nil || w.cfg.StreamLimits.MinOutputStreamFrameBytes == 0 || w.cfg.StreamLimits.MaxOutputMMRLeaves == 0 {
		return nil, fmt.Errorf("committed output stream limits are required")
	}
	w.stopActiveRecorder(event.TaskID)
	facts, err := w.taskFacts(ctx, event.TaskID)
	if err != nil {
		return nil, err
	}
	if saved.TaskHash != codec.Hash(facts.AcceptedTaskHash) {
		return nil, fmt.Errorf("completed model response task commitment differs from assignment")
	}
	frames, err := w.cfg.Persistence.OutputStreamFrames(ctx, event.TaskID)
	if err != nil {
		return nil, err
	}
	maxExpectedFrames := saved.FrameCount + uint64(len(saved.UnsavedFrames)) + 1
	if uint64(len(frames)) < saved.FrameCount || uint64(len(frames)) > maxExpectedFrames {
		return nil, fmt.Errorf("completed model response and signed frame journal disagree")
	}
	mmr, err := codec.NewMMR(codec.DomainOutputMMRV1)
	if err != nil {
		return nil, err
	}
	var total uint64
	for index, frame := range frames {
		if frame.Seq != uint64(index) || !utf8.Valid(frame.Text) || len(frame.Attachment) != 0 || len(frame.AttachmentSignature) != 0 {
			return nil, fmt.Errorf("completed model signed frame is invalid")
		}
		if uint64(len(frame.Text)) > ^uint64(0)-total {
			return nil, fmt.Errorf("completed model output size overflows")
		}
		total += uint64(len(frame.Text))
		if err := mmr.Append(frame.Text); err != nil {
			return nil, err
		}
		if mmr.Root() != frame.MMRRoot {
			return nil, fmt.Errorf("completed model frame root mismatch")
		}
		digest, err := nodewire.OutputChunkSigningDigest(w.cfg.ChainID, saved.TaskHash[:], w.cfg.DispatchTicketHash[:], frame.Seq, frame.MMRRoot[:])
		if err != nil {
			return nil, err
		}
		if err := signer.VerifyDigestSignature(w.cfg.SignerPubkey, digest, frame.WorkerSignature); err != nil {
			return nil, err
		}
	}
	pending := append([]byte(nil), saved.Pending...)
	effectiveFrameCount := saved.FrameCount + uint64(len(saved.UnsavedFrames))
	if len(saved.UnsavedFrames) > 0 {
		var toPersist []EvidenceRecord
		for idx, uf := range saved.UnsavedFrames {
			wantSeq := saved.FrameCount + uint64(idx)
			if uf.Seq != wantSeq || !utf8.Valid(uf.Text) || len(uf.Attachment) != 0 || len(uf.AttachmentSignature) != 0 || !bytes.HasPrefix(pending, uf.Text) {
				return nil, fmt.Errorf("completed model unsaved signed frame is invalid")
			}
			pending = pending[len(uf.Text):]
			if wantSeq < uint64(len(frames)) {
				existing := frames[wantSeq]
				if !bytes.Equal(existing.Text, uf.Text) || existing.MMRRoot != uf.MMRRoot || !bytes.Equal(existing.WorkerSignature, uf.WorkerSignature) {
					return nil, fmt.Errorf("completed model unsaved signed frame conflicts with journal")
				}
				continue
			}
			if uint64(len(uf.Text)) > ^uint64(0)-total {
				return nil, fmt.Errorf("completed model output size overflows")
			}
			total += uint64(len(uf.Text))
			if err := mmr.Append(uf.Text); err != nil {
				return nil, err
			}
			if mmr.Root() != uf.MMRRoot {
				return nil, fmt.Errorf("completed model unsaved frame root mismatch")
			}
			digest, err := nodewire.OutputChunkSigningDigest(w.cfg.ChainID, saved.TaskHash[:], w.cfg.DispatchTicketHash[:], uf.Seq, uf.MMRRoot[:])
			if err != nil {
				return nil, err
			}
			if err := signer.VerifyDigestSignature(w.cfg.SignerPubkey, digest, uf.WorkerSignature); err != nil {
				return nil, err
			}
			cloned := cloneOutputChunk(uf)
			encoded, err := json.Marshal(cloned)
			if err != nil {
				return nil, err
			}
			toPersist = append(toPersist, EvidenceRecord{TaskID: event.TaskID, Kind: OutputStreamFrameKind(cloned.Seq), Data: encoded})
			frames = append(frames, cloned)
		}
		if len(toPersist) > 0 {
			if _, err := persistEvidenceBatch(ctx, w.cfg.Persistence, toPersist); err != nil {
				return nil, err
			}
		}
	}
	if uint64(len(frames)) == effectiveFrameCount {
		if uint64(len(pending)) > ^uint64(0)-total || total+uint64(len(pending)) != saved.ObservedBytes {
			return nil, fmt.Errorf("completed model pending suffix is inconsistent")
		}
		total = saved.ObservedBytes
	} else {
		if saved.ObservedBytes != 0 && !bytes.Equal(frames[len(frames)-1].Text, pending) {
			return nil, fmt.Errorf("completed model final signed frame differs from retained suffix")
		}
		pending = nil
	}
	// A resumed task already streamed its first frame in an earlier run; there is
	// no first-frame latency left to measure, only frames to re-send.
	r := &outputStreamRecorder{w: w, ctx: ctx, event: event, taskHash: saved.TaskHash, mmr: mmr, frames: frames, pending: pending, total: total,
		tokens: lastFrameTokens(frames), firstFrameTraced: len(frames) > 0, asyncPersistence: w.asyncFramePersistenceEnabled()}
	r.startPersistence(len(frames))
	if w.deliveryPaused(ctx) {
		// Opening replays every journaled frame: a paused ticket sends none
		// (CD §8.6); they are replayed when delivery resumes.
		r.transportErr = ErrDeliveryPaused
		return r, nil
	}
	r.stream, r.transportErr = w.openOutputStream(ctx, event, saved.TaskHash, frames)
	return r, nil
}

func lastFrameTokens(frames []builderclient.OutputChunk) uint64 {
	if len(frames) == 0 {
		return 0
	}
	return frames[len(frames)-1].CumulativeGeneratedTokens
}

func (w *Worker) newOutputRecorder(ctx context.Context, event chainclient.AssignmentFinalized) (*outputStreamRecorder, error) {
	if w.cfg.StreamLimits == nil || w.cfg.StreamLimits.MinOutputStreamFrameBytes == 0 || w.cfg.StreamLimits.MaxOutputMMRLeaves == 0 {
		return nil, fmt.Errorf("committed output stream limits are required")
	}
	frames, err := w.cfg.Persistence.OutputStreamFrames(ctx, event.TaskID)
	if err != nil {
		return nil, err
	}
	if len(frames) > 0 {
		// Classified rather than left bare. This is the one refusal whose remedy
		// is definitively NOT another generation: the frames already carry this
		// node's signature over (task_hash, seq, mmr_root), so a second run would
		// sign a different prefix under one task hash. The scheduler must stop
		// here and say so, not spend a retry budget rediscovering it.
		return nil, modelservice.RegenerationForbidden(
			modelservice.FaultCodeOutputFramesAlreadySigned,
			fmt.Errorf("inference interrupted after signing output frames; cannot regenerate a different prefix for this task"),
			modelservice.FaultInt("signed_frames", len(frames)),
			modelservice.FaultStr("task", event.TaskID))
	}
	attempt, err := w.nextOutputStreamAttempt(ctx, event.TaskID)
	if err != nil {
		return nil, err
	}
	facts, err := w.taskFacts(ctx, event.TaskID)
	if err != nil {
		return nil, err
	}
	mmr, err := codec.NewMMR(codec.DomainOutputMMRV1)
	if err != nil {
		return nil, err
	}
	taskHash := codec.Hash(facts.AcceptedTaskHash)
	r := &outputStreamRecorder{
		w:                w,
		ctx:              ctx,
		event:            event,
		taskHash:         taskHash,
		mmr:              mmr,
		asyncPersistence: w.asyncFramePersistenceEnabled(),
	}
	if r.asyncPersistence {
		// Synchronous persistence journals every frame before it is sent, so a
		// restart finds the frames themselves and needs no marker; only the
		// asynchronous path can have a signed frame on the wire and nothing on
		// disk.
		if err := r.beginStartMarker(ctx, attempt); err != nil {
			return nil, err
		}
	}
	r.startPersistence(0)
	r.openStreamConcurrently(ctx)
	return r, nil
}

// signedFramesMayExist is the refusal for an attempt that started and has no
// clean-abort record.
func signedFramesMayExist(taskID, kind string) error {
	return modelservice.RegenerationForbidden(
		modelservice.FaultCodeOutputFramesAlreadySigned,
		fmt.Errorf("inference interrupted after signing output frames started; cannot regenerate a different prefix for this task"),
		modelservice.FaultInt("signed_frames", 0),
		modelservice.FaultStr("unpaired_marker", kind),
		modelservice.FaultStr("task", taskID))
}

// nextOutputStreamAttempt walks the attempt markers of this ticket and returns
// the first free attempt number, or the refusal if any earlier attempt may have
// signed a frame.
//
// Attempt n is settled when its abort record exists: that record is written
// only after the owning recorder sealed itself with no signature obtained, and
// a number with an abort record is never handed out again. Attempt n is
// unsettled -- regeneration forbidden -- when its started marker exists without
// the abort record: the attempt signed, or the process died before it could
// say it had not. The first n with neither record is free. An earlier attempt
// may have used that number with a marker write that never became durable; it
// did not sign, because signing waits for that write to succeed.
//
// A read failure other than "not found" fails the attempt without classifying
// it: nothing is known, so nothing is generated, and the scheduler may ask
// again.
func (w *Worker) nextOutputStreamAttempt(ctx context.Context, taskID string) (uint64, error) {
	exists := func(kind string) (bool, error) {
		_, err := w.cfg.Persistence.ReadArtifact(ctx, taskID, kind)
		if err == nil {
			return true, nil
		}
		if errors.Is(err, ErrCheckpointNotFound) {
			return false, nil
		}
		return false, err
	}
	if legacy, err := exists(legacyOutputStreamStartedKind); err != nil {
		return 0, err
	} else if legacy {
		return 0, signedFramesMayExist(taskID, legacyOutputStreamStartedKind)
	}
	for attempt := uint64(0); ; attempt++ {
		aborted, err := exists(OutputStreamAbortedKind(attempt))
		if err != nil {
			return 0, err
		}
		if aborted {
			continue
		}
		started, err := exists(OutputStreamStartedKind(attempt))
		if err != nil {
			return 0, err
		}
		if started {
			return 0, signedFramesMayExist(taskID, OutputStreamStartedKind(attempt))
		}
		return attempt, nil
	}
}

// beginStartMarker starts the durable write of this attempt's started marker
// and returns without waiting for it, so the write runs beside the generation
// request instead of ahead of it. beginFrameSigning is where it is waited for.
//
// The write is detached from the attempt's cancellation: a cancelled or timed
// out attempt still has to learn whether its marker landed, because that
// decides whether it owns the attempt number and may write the abort record.
func (r *outputStreamRecorder) beginStartMarker(ctx context.Context, attempt uint64) error {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return fmt.Errorf("output stream start marker nonce: %w", err)
	}
	r.startAttempt, r.startNonce = attempt, hex.EncodeToString(nonce[:])
	data, err := json.Marshal(outputStreamStartedMarker{
		TaskHash:           r.taskHash,
		DispatchTicketHash: r.w.cfg.DispatchTicketHash,
		Attempt:            attempt,
		Nonce:              r.startNonce,
	})
	if err != nil {
		return err
	}
	r.startDone = make(chan struct{})
	record := EvidenceRecord{TaskID: r.event.TaskID, Kind: OutputStreamStartedKind(attempt), Data: data}
	// The marker must be durable before the first frame is signed (D4): never a deferred-sync
	// write, whatever context reached here (store.WithDeferredSync rides on ctx values, which
	// WithoutCancel keeps).
	writeCtx := store.WithoutDeferredSync(context.WithoutCancel(ctx))
	go func() {
		defer close(r.startDone)
		r.startErr = r.w.cfg.Persistence.WriteEvidence(writeCtx, record)
	}()
	return nil
}

// awaitStartMarker waits for the started-marker write to finish, whatever its
// outcome. The marker write is the one persistence call that runs beside the
// attempt's own goroutine; the attempt waits for it here before it touches the
// persistence again, so a Persistence implementation sees this attempt's
// non-frame writes one at a time, as it did before the write was made
// concurrent.
func (r *outputStreamRecorder) awaitStartMarker() {
	if r.startDone != nil {
		<-r.startDone
	}
}

// beginFrameSigning must be called before every frame signature is requested,
// and paired with endFrameSigning. It holds the first signature until the
// started marker is durable, and refuses outright when the marker write failed
// or the attempt has already declared itself clean: in both cases a signature
// would be one no restart could know about.
func (r *outputStreamRecorder) beginFrameSigning(ctx context.Context) error {
	if r.startDone != nil {
		select {
		case <-r.startDone:
		case <-ctx.Done():
			return fmt.Errorf("output stream start marker not yet durable; no frame signed: %w", ctx.Err())
		}
		if r.startErr != nil {
			return fmt.Errorf("output stream start marker was not persisted; no frame signed: %w", r.startErr)
		}
	}
	r.gateMu.Lock()
	defer r.gateMu.Unlock()
	if r.sealed {
		return fmt.Errorf("output stream attempt already ended without signing; no frame signed")
	}
	r.signing++
	return nil
}

// endFrameSigning records whether the sign call returned a signature. A call
// that returned an error handed this process nothing it could send, which is
// the same position the synchronous path is in when its signer fails.
func (r *outputStreamRecorder) endFrameSigning(obtained bool) {
	r.gateMu.Lock()
	r.signing--
	if obtained {
		r.signed = true
	}
	r.gateMu.Unlock()
}

// abortCleanly pairs this attempt's started marker with an abort record when,
// and only when, the attempt provably never obtained a frame signature, so the
// next attempt may generate again. Every other outcome leaves the marker
// unpaired, which reads as "may have signed":
//
//   - a signature was obtained, or a sign call is still in flight;
//   - the marker write failed, so this recorder does not own the attempt
//     number (another recorder's marker may sit under it);
//   - the abort record could not be written.
//
// The recorder seals itself first, under the same lock beginFrameSigning takes,
// so no signature can be requested after the decision to write the record.
func (r *outputStreamRecorder) abortCleanly() {
	if r.startDone == nil {
		return
	}
	r.gateMu.Lock()
	clean := !r.signed && r.signing == 0 && !r.sealed
	if clean {
		r.sealed = true
	}
	r.gateMu.Unlock()
	if !clean {
		return
	}
	<-r.startDone
	if r.startErr != nil {
		return
	}
	data, err := json.Marshal(outputStreamAbortedRecord{
		TaskHash:           r.taskHash,
		DispatchTicketHash: r.w.cfg.DispatchTicketHash,
		Attempt:            r.startAttempt,
		Nonce:              r.startNonce,
	})
	if err == nil {
		// Detached from the attempt's context: a cancelled or timed-out attempt
		// is exactly the one that needs this record.
		err = r.w.cfg.Persistence.WriteEvidence(store.WithoutDeferredSync(context.WithoutCancel(r.ctx)), EvidenceRecord{
			TaskID: r.event.TaskID, Kind: OutputStreamAbortedKind(r.startAttempt), Data: data,
		})
	}
	if err != nil {
		r.w.cfg.Trace.ErrorEvent("output_stream_clean_abort_not_recorded",
			tasktrace.Str("task", r.event.TaskID),
			tasktrace.Uint("attempt", r.startAttempt),
			tasktrace.Err("error", err))
		return
	}
	r.w.cfg.Trace.Event("output_stream_clean_abort_recorded",
		tasktrace.Str("task", r.event.TaskID),
		tasktrace.Uint("attempt", r.startAttempt))
}

func cloneOutputChunk(c builderclient.OutputChunk) builderclient.OutputChunk {
	c.Text = append([]byte(nil), c.Text...)
	c.WorkerSignature = append([]byte(nil), c.WorkerSignature...)
	if len(c.Attachment) > 0 {
		c.Attachment = append([]byte(nil), c.Attachment...)
	}
	if len(c.AttachmentSignature) > 0 {
		c.AttachmentSignature = append([]byte(nil), c.AttachmentSignature...)
	}
	return c
}

func persistEvidenceBatch(ctx context.Context, p Persistence, records []EvidenceRecord) (int, error) {
	if len(records) == 0 {
		return 0, nil
	}
	if batcher, ok := p.(BatchEvidencePersistence); ok && len(records) > 1 {
		if err := batcher.WriteEvidenceBatch(store.WithoutDeferredSync(ctx), records); err != nil {
			return 0, err
		}
		return len(records), nil
	}
	for i, rec := range records {
		if err := p.WriteEvidence(store.WithoutDeferredSync(ctx), rec); err != nil {
			return i, err
		}
	}
	return len(records), nil
}

func (w *Worker) registerActiveRecorder(taskID string, r *outputStreamRecorder) {
	w.activeRecordersMu.Lock()
	if w.activeRecorders == nil {
		w.activeRecorders = make(map[string]*outputStreamRecorder)
	}
	prev := w.activeRecorders[taskID]
	w.activeRecorders[taskID] = r
	w.activeRecordersMu.Unlock()
	if prev != nil && prev != r {
		_, _ = prev.stopPersistence()
	}
}

func (w *Worker) unregisterActiveRecorder(taskID string, r *outputStreamRecorder) {
	w.activeRecordersMu.Lock()
	if w.activeRecorders[taskID] == r {
		delete(w.activeRecorders, taskID)
	}
	w.activeRecordersMu.Unlock()
}

func (w *Worker) stopActiveRecorder(taskID string) {
	w.activeRecordersMu.Lock()
	active := w.activeRecorders[taskID]
	delete(w.activeRecorders, taskID)
	w.activeRecordersMu.Unlock()
	if active != nil {
		_, _ = active.stopPersistence()
	}
}

func (w *Worker) flushActiveRecorder(taskID string) {
	w.activeRecordersMu.Lock()
	active := w.activeRecorders[taskID]
	w.activeRecordersMu.Unlock()
	if active != nil {
		_, _ = active.flushPersistence()
	}
}

func (r *outputStreamRecorder) startPersistence(initialDurable int) {
	r.durableFrames = initialDurable
	if !r.asyncPersistence {
		return
	}
	r.persistCond = sync.NewCond(&r.persistMu)
	r.persistDone = make(chan struct{})
	r.w.registerActiveRecorder(r.event.TaskID, r)
	go r.persistLoop()
}

func (r *outputStreamRecorder) persistenceError() error {
	if r.persistDone == nil {
		return nil
	}
	r.persistMu.Lock()
	err := r.persistErr
	r.persistMu.Unlock()
	return err
}

func (r *outputStreamRecorder) persistLoop() {
	defer close(r.persistDone)
	for {
		r.persistMu.Lock()
		for len(r.persistQueue) == 0 && !r.persistStop {
			r.persistCond.Wait()
		}
		if len(r.persistQueue) == 0 && r.persistStop {
			r.persistMu.Unlock()
			return
		}
		batch := r.persistQueue
		r.persistQueue = nil
		alreadyFailed := r.persistErr != nil
		r.persistMu.Unlock()

		if alreadyFailed {
			r.persistMu.Lock()
			r.persistFlushed += uint64(len(batch))
			r.persistCond.Broadcast()
			r.persistMu.Unlock()
			continue
		}

		records := make([]EvidenceRecord, 0, len(batch))
		var marshalErr error
		for _, chunk := range batch {
			encoded, err := json.Marshal(chunk)
			if err != nil {
				marshalErr = err
				break
			}
			records = append(records, EvidenceRecord{
				TaskID: r.event.TaskID,
				Kind:   OutputStreamFrameKind(chunk.Seq),
				Data:   encoded,
			})
		}

		var written int
		var writeErr error
		if len(records) > 0 {
			written, writeErr = persistEvidenceBatch(r.ctx, r.w.cfg.Persistence, records)
		}
		if writeErr == nil && marshalErr != nil {
			writeErr = marshalErr
		}

		r.persistMu.Lock()
		r.durableFrames += written
		if writeErr != nil && r.persistErr == nil {
			r.persistErr = writeErr
		}
		r.persistFlushed += uint64(len(batch))
		r.persistCond.Broadcast()
		r.persistMu.Unlock()
	}
}

// enqueuePersistence hands a signed OutputChunk to the background batch
// persistence worker without blocking the streaming hot path.
func (r *outputStreamRecorder) enqueuePersistence(chunk builderclient.OutputChunk) {
	if r.persistDone == nil {
		return
	}
	r.persistMu.Lock()
	if !r.persistStop {
		r.persistQueue = append(r.persistQueue, chunk)
		r.persistEnqueued++
		r.persistCond.Signal()
	}
	r.persistMu.Unlock()
}

// flushPersistence blocks until every frame enqueued so far has been drained
// and written (or failed) by the background batch-persistence goroutine.
func (r *outputStreamRecorder) flushPersistence() (int, error) {
	if r.persistDone == nil {
		return len(r.frames), nil
	}
	r.persistMu.Lock()
	target := r.persistEnqueued
	for r.persistFlushed < target {
		r.persistCond.Wait()
	}
	durable, err := r.durableFrames, r.persistErr
	r.persistMu.Unlock()
	return durable, err
}

// stopPersistence drains all remaining queued frames to disk, stops the
// background persistence goroutine, and returns the durable frame count and
// any persistence error. It is the crash-safety barrier before Fin and Receipt.
func (r *outputStreamRecorder) stopPersistence() (int, error) {
	r.w.unregisterActiveRecorder(r.event.TaskID, r)
	if r.persistDone == nil {
		return len(r.frames), nil
	}
	r.persistMu.Lock()
	r.persistStop = true
	r.persistCond.Broadcast()
	r.persistMu.Unlock()
	<-r.persistDone
	r.persistMu.Lock()
	durable, err := r.durableFrames, r.persistErr
	r.persistMu.Unlock()
	return durable, err
}

func (r *outputStreamRecorder) snapshotCompletedInference(requestDigest codec.Hash, resp modelservice.InferResponse) completedModelInference {
	durable, _ := r.flushPersistence()
	r.streamMu.Lock()
	frames := append([]builderclient.OutputChunk(nil), r.frames...)
	r.streamMu.Unlock()
	if durable > len(frames) {
		durable = len(frames)
	}
	var unsaved []builderclient.OutputChunk
	var pendingSuffix []byte
	if durable < len(frames) {
		unsaved = make([]builderclient.OutputChunk, len(frames)-durable)
		for i, f := range frames[durable:] {
			unsaved[i] = cloneOutputChunk(f)
			pendingSuffix = append(pendingSuffix, f.Text...)
		}
	}
	pendingSuffix = append(pendingSuffix, r.pending...)
	return completedModelInference{
		RequestDigest: requestDigest,
		TaskHash:      r.taskHash,
		Response:      resp,
		FrameCount:    uint64(durable),
		Pending:       pendingSuffix,
		ObservedBytes: r.total,
		UnsavedFrames: unsaved,
	}
}

// openStreamConcurrently opens the output stream while the model starts
// generating, instead of before it: resolving the Task Builders and the
// handshakes with each of them no longer delay the generation request.
//
// Nothing about the frames depends on the stream. A frame's seq, MMR root and
// signature depend only on the task hash, which is already known; anti-resign
// crash protection is the attempt's started marker, written durably beside the
// generation request and waited for before the first frame is signed, while
// per-frame disk writes run in batches in persistLoop (or synchronously before
// send when AsyncFramePersistence is disabled, where no marker is written) and
// synchronize at finish() before any Fin or InferReceipt is emitted. A frame signed before the stream is up waits in frames, and the
// opener sends the waiting frames, in order, the moment the stream is up --
// stopping immediately if background persistence has recorded an error.
//
// A failed open is what it was before: the transport error is kept, the model
// keeps generating, every frame is signed and persisted before finish()
// completes, and the stream is reopened with those durable frames as replay
// when the output is stored. Failing the attempt instead would forbid it from
// ever completing, because signed frames may not be regenerated.
func (r *outputStreamRecorder) openStreamConcurrently(ctx context.Context) {
	openCtx, cancel := context.WithCancel(ctx)
	r.cancelOpen = cancel
	r.openPending = true
	r.openDone = make(chan struct{})
	prepareStartedAt := prepareFromContext(ctx).markStreamConcurrent()
	go func() {
		defer close(r.openDone)
		var timing streamOpenTiming
		var stream builderclient.TaskOutputStream
		err := error(ErrDeliveryPaused)
		if !r.w.deliveryPaused(openCtx) {
			stream, err = r.w.openOutputStreamTimed(openCtx, r.event, r.taskHash, nil, &timing)
		}
		openedAt := time.Now()
		r.streamMu.Lock()
		r.stream, r.transportErr = stream, err
		if r.stream != nil && r.w.deliveryPaused(openCtx) {
			// Paused while the stream opened: nothing is sent on it; the
			// journal replays every frame when delivery resumes.
			_ = r.stream.Close()
			r.stream, r.transportErr = nil, ErrDeliveryPaused
		}
		queued := len(r.frames)
		for _, frame := range r.frames {
			if r.stream == nil || r.persistenceError() != nil {
				break
			}
			r.sendLocked(frame)
		}
		r.openPending = false
		attached := r.stream != nil
		r.streamMu.Unlock()
		since := tasktrace.Field{}
		if !prepareStartedAt.IsZero() {
			since = tasktrace.Millis("since_prepare_started_ms", openedAt.Sub(prepareStartedAt))
		}
		traceOpened := r.w.cfg.Trace.Event
		if err != nil {
			traceOpened = r.w.cfg.Trace.ErrorEvent
		}
		traceOpened("output_stream_opened",
			tasktrace.Str("task", r.event.TaskID),
			tasktrace.Millis("resolve_builders_ms", timing.resolveBuilders),
			tasktrace.Millis("open_stream_ms", timing.openStream),
			tasktrace.Int("builders", timing.builders),
			since,
			// Frames signed before the stream was up and sent on it right
			// after: non-zero means generation outran the handshakes.
			tasktrace.Int("frames_queued", queued),
			tasktrace.Bool("transport_attached", attached),
			tasktrace.Err("error", err))
	}()
}

// frameCount returns the number of signed output frames recorded so far.
func (r *outputStreamRecorder) frameCount() int {
	r.streamMu.Lock()
	defer r.streamMu.Unlock()
	return len(r.frames)
}

// awaitOpen waits for a concurrent stream open to land. The open runs under a
// context derived from the attempt's, so it cannot outlive the attempt.
// Afterwards the stream fields are only used by the attempt's goroutine.
func (r *outputStreamRecorder) awaitOpen() {
	if r.openDone != nil {
		<-r.openDone
	}
}

// release closes a stream that was not handed over to the storing step and
// cancels the context it was opened under. A pending open is cancelled first
// and waited for, so nothing is left running.
func (r *outputStreamRecorder) release() {
	_, _ = r.stopPersistence()
	r.abortCleanly()
	// cancelOpen is still set only when the stream was not handed over, so
	// whatever it opened is being discarded.
	if r.cancelOpen != nil {
		r.cancelOpen()
		r.cancelOpen = nil
	}
	r.awaitOpen()
	if r.stream != nil {
		_ = r.stream.Close()
		r.stream = nil
	}
}

// sendLocked sends one signed frame, dropping the stream on a transport
// failure; the frame stays retained in frames (flushed to the durable journal
// before Fin/replay) and is replayed on the next open.
// Callers hold streamMu or are the only user of the stream.
func (r *outputStreamRecorder) sendLocked(chunk builderclient.OutputChunk) {
	if err := r.stream.SendChunk(chunk); err != nil {
		r.transportErr = err
		_ = r.stream.Close()
		r.stream = nil
	}
}

// openOutputStream opens the output stream to the dispatching Builder only
// (CD §5.2 W11, C1). It forwards to the user and syncs the Task Builder
// group's copies; the Worker never pushes frames to the others.
//
// The request authorization binds the recipient's operator address, so the
// token names the dispatching Builder.
func (w *Worker) openOutputStream(ctx context.Context, event chainclient.AssignmentFinalized, taskHash codec.Hash, frames []builderclient.OutputChunk) (builderclient.TaskOutputStream, error) {
	var timing streamOpenTiming
	stream, err := w.openOutputStreamTimed(ctx, event, taskHash, frames, &timing)
	prepareFromContext(ctx).observeStreamOpen(timing)
	return stream, err
}

// streamOpenTiming is one stream open's share of the preparation timing. It
// is kept apart from Worker.prepare so an open running beside the generation
// does not write the Worker's fields.
type streamOpenTiming struct {
	resolveBuilders time.Duration
	openStream      time.Duration
	builders        int
	resolved        bool
}

func (w *Worker) openOutputStreamTimed(ctx context.Context, event chainclient.AssignmentFinalized, taskHash codec.Hash, frames []builderclient.OutputChunk, timing *streamOpenTiming) (builderclient.TaskOutputStream, error) {
	resolveStartedAt := time.Now()
	endpoints, err := w.dispatchingBuilder(ctx, receivingBuilderRef(event))
	timing.resolveBuilders += time.Since(resolveStartedAt)
	if err != nil {
		return nil, err
	}
	// Reported beside open_stream_ms, because the loop below opens one stream
	// per Builder in turn: the count is what the duration has to be read against.
	timing.builders, timing.resolved = len(endpoints), true
	openStartedAt := time.Now()
	defer func() { timing.openStream += time.Since(openStartedAt) }()
	digest, err := builderclient.TaskDataOutputStreamBodyDigest(taskHash.String(), event.SessionID, event.TaskID)
	if err != nil {
		return nil, err
	}
	key := builderclient.TaskDataKey{TaskHash: taskHash.String(), SessionID: event.SessionID, TaskID: event.TaskID, Kind: builderclient.DataKindOutput}
	// The Worker signs the plaintext OutputStreamHeaderV2 once per stream with
	// the same service key that signs the frames and the fin; the published
	// header vector names that key.
	headerDigest, err := builderclient.OutputStreamHeaderDigest(w.cfg.ChainID, taskHash.String(), w.cfg.DispatchTicketHash)
	if err != nil {
		return nil, err
	}
	headerSignature, err := w.signDigest(ctx, headerDigest)
	if err != nil {
		return nil, fmt.Errorf("sign output stream header: %w", err)
	}
	// Opened together rather than one after another. Each open is a TLS
	// handshake and a round trip for the header acknowledgement, and the
	// Builders share nothing that would order them: separate endpoints,
	// separate authorisation, the same header signature and the same replay
	// frames. In turn they cost the sum of the handshakes; together they cost
	// the slowest one, which on a node deployed away from the Builders is the
	// difference between most of the wait before the first token and a third of
	// it.
	//
	// Results are written by index, never appended. The fan-out pairs the two
	// slices by position and names a failing Builder by looking its address up
	// at the stream's index, so an open that finishes early must not take an
	// earlier slot.
	streams := make([]builderclient.TaskOutputStream, len(endpoints))
	builders := make([]string, len(endpoints))
	errs := make([]error, len(endpoints))
	closeOpened := func() {
		for _, opened := range streams {
			if opened != nil {
				_ = opened.Close()
			}
		}
	}
	var wg sync.WaitGroup
	for i, endpoint := range endpoints {
		wg.Go(func() {
			auth, err := w.cfg.TaskDataAuth.SignRequest(ctx, "UploadTaskOutputStream", key, endpoint.OperatorAddress, digest)
			if err != nil {
				errs[i] = err
				return
			}
			stream, err := w.cfg.TaskData.OpenTaskOutputStream(
				builderclient.WithTLSPubkeyHash(ctx, endpoint.TLSPubkeyHash), endpoint.Endpoint,
				builderclient.OutputStreamRequest{
					TaskHash:           taskHash.String(),
					SessionID:          event.SessionID,
					TaskID:             event.TaskID,
					Auth:               auth,
					HeaderSignature:    headerSignature,
					ReplayChunks:       frames,
					DispatchTicketHash: w.cfg.DispatchTicketHash,
					SegmentParserSpec:  w.cfg.SegmentParserSpec,
				})
			if err != nil {
				errs[i] = fmt.Errorf("open output stream to Task Builder %s: %w", endpoint.OperatorAddress, err)
				return
			}
			streams[i] = stream
			builders[i] = endpoint.OperatorAddress
		})
	}
	// Every open is waited for before any is judged, so a refusal cannot leave
	// a handshake still running against a Builder nobody will stream to. The
	// first failure in Builder order is reported, which is the one the serial
	// loop would have reached.
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			closeOpened()
			return nil, err
		}
	}
	fanOut, err := newFanOutOutputStream(streams, builders)
	if err != nil {
		closeOpened()
		return nil, err
	}
	return fanOut, nil
}

func (r *outputStreamRecorder) ObserveInferFrame(ctx context.Context, frame modelservice.InferStreamFrame) error {
	if r.err != nil {
		return r.err
	}
	if frame.TaskID != r.event.TaskID || frame.RequestID != "infer-"+r.event.TaskID {
		r.err = fmt.Errorf("model stream frame identity mismatch")
		_, _ = r.stopPersistence()
		return r.err
	}
	if frame.Done {
		return nil
	}
	r.tokens += uint64(len(frame.TokenIDs))
	if !utf8.ValidString(frame.TextDelta) {
		r.err = fmt.Errorf("model stream text is not UTF-8")
		_, _ = r.stopPersistence()
		return r.err
	}
	if len(frame.TextDelta) > 0 && r.firstDeltaAt.IsZero() {
		r.firstDeltaAt = time.Now()
		r.w.cfg.Trace.Event("output_first_delta",
			tasktrace.Str("task", r.event.TaskID),
			tasktrace.Millis("since_infer_started_ms", r.firstDeltaAt.Sub(r.inferStartedAt)),
			r.sincePrepareStarted(r.firstDeltaAt),
			tasktrace.Int("delta_bytes", len(frame.TextDelta)))
	}
	limit := r.w.cfg.MaxOutputBytes
	if limit == 0 {
		limit = 64 << 20
	}
	if uint64(len(frame.TextDelta)) > limit-r.total {
		r.err = fmt.Errorf("streamed output exceeds local byte limit")
		_, _ = r.stopPersistence()
		return r.err
	}
	r.total += uint64(len(frame.TextDelta))
	r.pending = append(r.pending, frame.TextDelta...)
	if r.deferredErr == nil && uint64(len(r.pending)) >= minFrameBytes(r.w.cfg.StreamLimits.MinOutputStreamFrameBytes, r.mmr.LeafCount()) {
		if err := r.emit(ctx, r.pending); err != nil {
			var deferred deferredFrameError
			if errors.As(err, &deferred) {
				r.deferredErr = deferred.err
			} else {
				r.err = err
				_, _ = r.stopPersistence()
			}
		} else {
			r.pending = nil
		}
	}
	return r.err
}

func (r *outputStreamRecorder) emit(ctx context.Context, text []byte) error {
	if perr := r.persistenceError(); perr != nil {
		return deferredFrameError{err: perr}
	}
	if r.mmr.LeafCount() >= r.w.cfg.StreamLimits.MaxOutputMMRLeaves {
		return fmt.Errorf("output MMR leaf limit exceeded")
	}
	seq := r.mmr.LeafCount()
	candidate := r.mmr.Clone()
	if err := candidate.Append(text); err != nil {
		return err
	}
	root := candidate.Root()
	digest, err := nodewire.OutputChunkSigningDigest(r.w.cfg.ChainID, r.taskHash[:], r.w.cfg.DispatchTicketHash[:], seq, root[:])
	if err != nil {
		return err
	}
	if err := r.beginFrameSigning(ctx); err != nil {
		return err
	}
	signature, err := r.w.signDigest(ctx, digest)
	r.endFrameSigning(err == nil)
	if err != nil {
		if errors.Is(err, signer.ErrRetryable) || builderclient.IsRetryable(err) {
			return deferredFrameError{err: err}
		}
		return err
	}
	chunk := builderclient.OutputChunk{Seq: seq, Text: append([]byte(nil), text...), MMRRoot: root, WorkerSignature: signature, CumulativeGeneratedTokens: r.tokens}
	if !r.asyncPersistence {
		encoded, err := json.Marshal(chunk)
		if err != nil {
			return err
		}
		if err := r.w.cfg.Persistence.WriteEvidence(store.WithoutDeferredSync(ctx), EvidenceRecord{TaskID: r.event.TaskID, Kind: OutputStreamFrameKind(seq), Data: encoded}); err != nil {
			return deferredFrameError{err: err}
		}
	} else if perr := r.persistenceError(); perr != nil {
		return deferredFrameError{err: perr}
	}
	// When asyncPersistence is enabled (default), send immediately and enqueue
	// batched disk persistence off the hot path (halting further sends as soon
	// as persistErr is observed, and blocking on stopPersistence in finish()
	// before any Fin or InferReceipt); when disabled, the frame is already
	// durable on disk above before entering streamMu. The append and the send
	// are one step under streamMu, so a stream landing from a concurrent open
	// either replays this frame from memory or lets it be sent here, never both
	// and never neither.
	r.streamMu.Lock()
	r.mmr = candidate
	r.frames = append(r.frames, chunk)
	attached, pending := r.stream != nil, r.openPending
	// Keep collecting model output after a network failure. The same signed
	// frames can then resume without rerunning generation or rechunking.
	// While an open is pending the frame waits in frames and the opener sends it.
	sentAt := time.Now()
	if r.stream != nil && !r.openPending {
		if r.w.deliveryPaused(ctx) {
			// Paused: drop the stream so seq order is kept; the journal
			// replays every frame when delivery resumes.
			_ = r.stream.Close()
			r.stream, r.transportErr = nil, ErrDeliveryPaused
		} else {
			r.sendLocked(chunk)
		}
	}
	r.streamMu.Unlock()
	if r.asyncPersistence {
		r.enqueuePersistence(chunk)
	}
	if !r.firstFrameTraced && !r.inferStartedAt.IsZero() {
		r.firstFrameTraced = true
		now := sentAt
		// since_first_delta_ms is the share of the wait that is this node's
		// chunking rather than the engine's time to think; it is absent when the
		// frame did not come from a stream this run observed -- a resumed task, or
		// the tail frame of a generation that never reached the minimum size.
		sinceDelta := tasktrace.Field{}
		if !r.firstDeltaAt.IsZero() {
			sinceDelta = tasktrace.Millis("since_first_delta_ms", now.Sub(r.firstDeltaAt))
		}
		// The latency is measured at sentAt, taken right after the frame was
		// signed and committed to frames (persisted synchronously before send
		// when asyncPersistence is disabled, or queued to persistLoop right
		// after streamMu when enabled). A transport that is gone or still
		// opening only means the frame is sent later, never regenerated.
		r.w.cfg.Trace.Event("output_first_frame",
			tasktrace.Str("task", r.event.TaskID), tasktrace.Uint("seq", seq),
			tasktrace.Int("frame_bytes", len(text)),
			tasktrace.Millis("since_infer_started_ms", now.Sub(r.inferStartedAt)),
			r.sincePrepareStarted(now),
			sinceDelta,
			tasktrace.Uint("min_frame_bytes", uint64(r.w.cfg.StreamLimits.MinOutputStreamFrameBytes)),
			// transport_attached and stream_pending describe the stream at
			// the moment the frame was committed. attached: the frame was
			// sent now. Not attached and pending: the concurrent open had not
			// landed; the frame waits in frames and was sent the moment it did
			// (output_stream_opened reports when, and frames_queued). Not
			// attached and not pending: the open failed or the transport
			// dropped; the durable frames are replayed when the stream is
			// reopened to store the output after finish()'s flush barrier.
			tasktrace.Bool("transport_attached", attached),
			tasktrace.Bool("stream_pending", pending))
	}
	return nil
}

func (r *outputStreamRecorder) finish(ctx context.Context, output []byte, generatedTokens uint64) ([]uint64, error) {
	if r.err != nil {
		return nil, r.err
	}
	if r.deferredErr != nil {
		return nil, r.deferredErr
	}
	// The tail frame reports the whole generation; a unary transport observed
	// no stream frames at all.
	r.tokens = max(r.tokens, generatedTokens)
	// The tail frame and the hand-over below need the stream settled: up with
	// every earlier frame sent on it, or failed.
	r.awaitOpen()
	if r.total == 0 && len(r.frames) == 0 && len(output) > 0 {
		// Unary model transports still deliver through the signed frame protocol.
		limit := r.w.cfg.MaxOutputBytes
		if limit == 0 {
			limit = 64 << 20
		}
		if uint64(len(output)) > limit || !utf8.Valid(output) {
			return nil, fmt.Errorf("model output exceeds byte limit or is not UTF-8")
		}
		r.pending = append([]byte(nil), output...)
		r.total = uint64(len(output))
	}
	var observed bytes.Buffer
	for _, frame := range r.frames {
		observed.Write(frame.Text)
	}
	observed.Write(r.pending)
	if !bytes.Equal(observed.Bytes(), output) {
		return nil, fmt.Errorf("model stream does not reassemble to final output")
	}
	if len(r.pending) > 0 || len(r.frames) == 0 {
		if err := r.emit(ctx, r.pending); err != nil {
			return nil, err
		}
		r.pending = nil
	}
	// Crash-safety barrier: block until the background batch-persistence worker
	// has flushed and synced every emitted frame to durable storage before
	// handing over the stream for Fin or constructing/submitting the InferReceipt.
	durable, persistErr := r.stopPersistence()
	if persistErr != nil {
		return nil, persistErr
	}
	if durable != len(r.frames) {
		return nil, fmt.Errorf("output stream frame journal incomplete: durable=%d emitted=%d", durable, len(r.frames))
	}
	if r.stream != nil {
		// The signed receipt is relayed before waiting for the Builder's Fin
		// acknowledgement. Transfer this stream to that later finalization step.
		r.w.handOverOutputStream(ctx, r.event.TaskID, r.stream, r.cancelOpen)
		r.cancelOpen = nil
		r.stream = nil
	}
	lengths := make([]uint64, len(r.frames))
	for i, frame := range r.frames {
		lengths[i] = uint64(len(frame.Text))
	}
	return lengths, nil
}

// outputCommit is what a stored stream must match: the receipt's, or before
// the record the output descriptor's.
type outputCommit struct {
	TaskHash   codec.Hash
	OutputHash string
	LeafCount  uint64
	SizeBytes  uint64
}

func receiptCommit(r builderclient.SignedInferReceipt) (outputCommit, error) {
	raw, err := hex.DecodeString(r.TaskHash)
	if err != nil || len(raw) != 32 {
		return outputCommit{}, fmt.Errorf("receipt task_hash is invalid")
	}
	return outputCommit{TaskHash: codec.Hash(raw), OutputHash: r.OutputHash, LeafCount: r.OutputLeafCount, SizeBytes: r.OutputSizeBytes}, nil
}

// ensureFinDelivered sends the signed Fin to the dispatching Builder before
// any receipt exists (CD §5.2 W11): the stream is checked against the output
// descriptor instead.
func (w *Worker) ensureFinDelivered(ctx context.Context, event chainclient.AssignmentFinalized) error {
	descriptor, err := w.loadOutputDescriptor(ctx, event.TaskID)
	if err != nil {
		return err
	}
	facts, err := w.taskFacts(ctx, event.TaskID)
	if err != nil {
		return err
	}
	var size uint64
	for _, n := range descriptor.OutputChunkLengths {
		size += n
	}
	return w.ensureOutputStreamStored(ctx, event, outputCommit{
		TaskHash: codec.Hash(facts.AcceptedTaskHash), OutputHash: descriptor.OutputHash.String(),
		LeafCount: uint64(len(descriptor.OutputChunkLengths)), SizeBytes: size,
	})
}

func (w *Worker) ensureOutputStreamStored(ctx context.Context, event chainclient.AssignmentFinalized, want outputCommit) error {
	w.flushActiveRecorder(event.TaskID)
	frames, err := w.cfg.Persistence.OutputStreamFrames(ctx, event.TaskID)
	if err != nil {
		return err
	}
	if len(frames) == 0 || uint64(len(frames)) != want.LeafCount || frames[len(frames)-1].MMRRoot.String() != want.OutputHash {
		return fmt.Errorf("retained output frames do not match the committed output")
	}
	taskHash := want.TaskHash
	descriptor, err := w.loadOutputDescriptor(ctx, event.TaskID)
	if err != nil {
		return err
	}
	if descriptor.OutputHash.String() != want.OutputHash || descriptor.FinishReason == nodewire.FinishReasonV1Unspecified {
		return fmt.Errorf("output descriptor does not match the committed output or carry a successful finish reason")
	}
	mmr, err := codec.NewMMR(codec.DomainOutputMMRV1)
	if err != nil {
		return err
	}
	var total uint64
	for index, frame := range frames {
		if frame.Seq != uint64(index) || !utf8.Valid(frame.Text) || len(frame.Attachment) != 0 || len(frame.AttachmentSignature) != 0 {
			return fmt.Errorf("retained output frame sequence, text, or attachment is invalid")
		}
		if uint64(len(frame.Text)) > want.SizeBytes-total {
			return fmt.Errorf("retained output frames exceed the committed output size")
		}
		total += uint64(len(frame.Text))
		if err := mmr.Append(frame.Text); err != nil {
			return err
		}
		if mmr.Root() != frame.MMRRoot {
			return fmt.Errorf("retained output frame MMR root mismatch")
		}
		digest, err := nodewire.OutputChunkSigningDigest(w.cfg.ChainID, taskHash[:], w.cfg.DispatchTicketHash[:], frame.Seq, frame.MMRRoot[:])
		if err != nil {
			return err
		}
		if err := signer.VerifyDigestSignature(w.cfg.SignerPubkey, digest, frame.WorkerSignature); err != nil {
			return fmt.Errorf("retained output frame signature: %w", err)
		}
	}
	if total != want.SizeBytes {
		return fmt.Errorf("retained output frame byte count differs from the committed output")
	}
	fin, err := w.loadOrCreateOutputFin(ctx, event.TaskID, taskHash, frames[len(frames)-1].Seq, mmr.Root(), descriptor.FinishReason)
	if err != nil {
		return err
	}
	if data, err := w.cfg.Persistence.ReadArtifact(ctx, event.TaskID, "worker-output-stream-stored"); err == nil {
		var saved storedOutputStream
		if err := json.Unmarshal(data, &saved); err != nil {
			return err
		}
		if saved.TaskHash != taskHash || saved.BuilderOperator != event.BuilderOperatorAddress || saved.Result.OutputMMRRoot.String() != want.OutputHash || saved.Result.LeafCount != want.LeafCount || saved.Result.LastSeq+1 != want.LeafCount {
			return fmt.Errorf("stored output stream acknowledgement differs from the committed output")
		}
		return nil
	}
	// Re-checked right before the send: the caller's check may be a whole
	// frame verification pass old, and a REJECTED notice can land in between.
	if w.deliveryPaused(ctx) {
		return fmt.Errorf("%w: the Fin stays local", ErrDeliveryPaused)
	}
	stream, cleanupStream := w.takeOutputStream(ctx, event.TaskID)
	if stream == nil {
		stream, err = w.openOutputStream(ctx, event, taskHash, frames)
		if err != nil {
			return err
		}
		cleanupStream = func() { _ = stream.Close() }
	}
	defer cleanupStream()
	result, err := stream.Finish(fin)
	if err != nil {
		return err
	}
	if result.OutputMMRRoot.String() != want.OutputHash || result.LeafCount != want.LeafCount || result.LastSeq != want.LeafCount-1 {
		return fmt.Errorf("stored output stream differs from the committed output")
	}
	return w.persistStoredStream(ctx, event, taskHash, result)
}

func (w *Worker) loadOrCreateOutputFin(ctx context.Context, taskID string, taskHash codec.Hash, finalSeq uint64, root codec.Hash, reason nodewire.FinishReasonV1) (builderclient.OutputFin, error) {
	validate := func(fin signedOutputFin) (builderclient.OutputFin, error) {
		if fin.TaskHash != taskHash || fin.FinalSeq != finalSeq || fin.OutputMMRRoot != root || fin.FinishReason != reason {
			return builderclient.OutputFin{}, fmt.Errorf("persisted output Fin differs from committed output")
		}
		digest, err := nodewire.OutputFinSigningDigest(w.cfg.ChainID, taskHash[:], w.cfg.DispatchTicketHash[:], finalSeq, root[:], reason)
		if err != nil {
			return builderclient.OutputFin{}, err
		}
		if err := signer.VerifyDigestSignature(w.cfg.SignerPubkey, digest, fin.WorkerSignature); err != nil {
			return builderclient.OutputFin{}, fmt.Errorf("persisted output Fin signature: %w", err)
		}
		return builderclient.OutputFin{FinishReason: reason, WorkerSignature: append([]byte(nil), fin.WorkerSignature...)}, nil
	}

	data, err := w.cfg.Persistence.ReadArtifact(ctx, taskID, OutputStreamFinKind)
	if err == nil {
		var saved signedOutputFin
		if err := json.Unmarshal(data, &saved); err != nil {
			return builderclient.OutputFin{}, err
		}
		return validate(saved)
	}
	if !errors.Is(err, ErrCheckpointNotFound) {
		return builderclient.OutputFin{}, err
	}
	digest, err := nodewire.OutputFinSigningDigest(w.cfg.ChainID, taskHash[:], w.cfg.DispatchTicketHash[:], finalSeq, root[:], reason)
	if err != nil {
		return builderclient.OutputFin{}, err
	}
	signature, err := w.signDigest(ctx, digest)
	if err != nil {
		return builderclient.OutputFin{}, err
	}
	saved := signedOutputFin{TaskHash: taskHash, FinalSeq: finalSeq, OutputMMRRoot: root, FinishReason: reason, WorkerSignature: append([]byte(nil), signature...)}
	if _, err := validate(saved); err != nil {
		return builderclient.OutputFin{}, fmt.Errorf("locally verify output Fin: %w", err)
	}
	encoded, err := json.Marshal(saved)
	if err != nil {
		return builderclient.OutputFin{}, err
	}
	if err := w.cfg.Persistence.WriteEvidence(ctx, EvidenceRecord{TaskID: taskID, Kind: OutputStreamFinKind, Data: encoded}); err != nil {
		return builderclient.OutputFin{}, err
	}
	return validate(saved)
}

func (w *Worker) handOverOutputStream(ctx context.Context, taskID string, stream builderclient.TaskOutputStream, cancel context.CancelFunc) {
	if exec := taskExecutionFromContext(ctx); exec != nil && exec.taskID == taskID {
		exec.handOverStream(stream, cancel)
		return
	}
	w.streamsMu.Lock()
	if w.streams == nil {
		w.streams = make(map[string]handedOverStream)
	}
	old := w.streams[taskID]
	w.streams[taskID] = handedOverStream{stream: stream, cancel: cancel}
	w.streamsMu.Unlock()
	old.close()
}

func (w *Worker) takeOutputStream(ctx context.Context, taskID string) (builderclient.TaskOutputStream, func()) {
	if exec := taskExecutionFromContext(ctx); exec != nil && exec.taskID == taskID {
		return exec.takeStream()
	}
	w.streamsMu.Lock()
	defer w.streamsMu.Unlock()
	handed, ok := w.streams[taskID]
	if !ok || handed.stream == nil {
		return nil, func() {}
	}
	delete(w.streams, taskID)
	return handed.stream, func() {
		_ = handed.stream.Close()
		if handed.cancel != nil {
			handed.cancel()
		}
	}
}

func (w *Worker) activeOutputStream(taskID string) builderclient.TaskOutputStream {
	w.streamsMu.Lock()
	defer w.streamsMu.Unlock()
	return w.streams[taskID].stream
}

func (w *Worker) closeOutputStream() {
	w.streamsMu.Lock()
	streams := w.streams
	w.streams = nil
	w.streamsMu.Unlock()
	for _, handed := range streams {
		handed.close()
	}
}

type storedOutputStream struct {
	TaskHash        codec.Hash
	BuilderOperator string
	Result          builderclient.OutputStreamResult
}

func (w *Worker) persistStoredStream(ctx context.Context, event chainclient.AssignmentFinalized, taskHash codec.Hash, result builderclient.OutputStreamResult) error {
	data, err := json.Marshal(storedOutputStream{TaskHash: taskHash, BuilderOperator: event.BuilderOperatorAddress, Result: result})
	if err != nil {
		return err
	}
	return w.cfg.Persistence.WriteEvidence(ctx, EvidenceRecord{TaskID: event.TaskID, Kind: "worker-output-stream-stored", Data: data})
}
