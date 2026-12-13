package worker

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// failingFirstInferModel fails its first Infer call before the engine produced
// anything, the way a 429, a 5xx or an engine restart does, and delegates every
// later call.
type failingFirstInferModel struct {
	modelservice.Client
	calls atomic.Int32
	// fail is what the first call does instead of generating.
	fail func(context.Context) error
}

func (m *failingFirstInferModel) Infer(ctx context.Context, request modelservice.InferRequest) (modelservice.InferResponse, error) {
	if m.calls.Add(1) == 1 {
		return modelservice.InferResponse{}, m.fail(ctx)
	}
	return m.Client.Infer(ctx, request)
}

// frameSignCounter counts the output frame (and Fin) signatures requested,
// telling the stream header apart by its digest as failingSecondFrameSigner
// does.
type frameSignCounter struct {
	signer.DigestSigner
	header codec.Hash
	frames atomic.Int32
}

func newFrameSignCounter(t *testing.T, h harness, event chainclient.AssignmentFinalized) *frameSignCounter {
	t.Helper()
	facts, err := h.worker.taskFacts(context.Background(), event.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	header, err := builderclient.OutputStreamHeaderDigest(h.worker.cfg.ChainID, codec.Hash(facts.AcceptedTaskHash).String(), h.worker.cfg.DispatchTicketHash)
	if err != nil {
		t.Fatal(err)
	}
	return &frameSignCounter{DigestSigner: h.worker.cfg.Signer, header: header}
}

func (s *frameSignCounter) SignDigest(ctx context.Context, request signer.DigestRequest) ([]byte, error) {
	if request.Digest != s.header {
		s.frames.Add(1)
	}
	return s.DigestSigner.SignDigest(ctx, request)
}

func evidenceKindExists(t *testing.T, p Persistence, taskID, kind string) bool {
	t.Helper()
	_, err := p.ReadArtifact(context.Background(), taskID, kind)
	if err == nil {
		return true
	}
	if !errors.Is(err, ErrCheckpointNotFound) {
		t.Fatalf("ReadArtifact(%s) = %v", kind, err)
	}
	return false
}

func isSignedFramesRefusal(err error) bool {
	return modelservice.ClassOf(err) == modelservice.FaultRegenerationForbidden &&
		modelservice.FaultCode(err) == modelservice.FaultCodeOutputFramesAlreadySigned
}

func textFrame(event chainclient.AssignmentFinalized, text string) modelservice.InferStreamFrame {
	return modelservice.InferStreamFrame{TaskID: event.TaskID, RequestID: "infer-" + event.TaskID, TextDelta: text}
}

// An engine failure that left no signed frame must not stop the task: the
// attempt records a clean abort and the next attempt generates and delivers.
// Covers a retryable engine error and an attempt whose own context expired
// (the abort record must still be written from a dead context).
func TestEngineFailureBeforeAnyFrameRecordsCleanAbortAndRetrySucceeds(t *testing.T) {
	cases := map[string]struct {
		fail       func(context.Context) error
		attemptCtx func() (context.Context, context.CancelFunc)
	}{
		"engine 429": {
			fail: func(context.Context) error {
				return errors.New("modelservice local: /v1/completions returned status 429")
			},
			attemptCtx: func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) },
		},
		"attempt timed out in prefill": {
			fail: func(ctx context.Context) error { <-ctx.Done(); return ctx.Err() },
			attemptCtx: func() (context.Context, context.CancelFunc) {
				return context.WithTimeout(context.Background(), 30*time.Millisecond)
			},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			enableEvidenceSchema(&h)
			event := finalizedTask()
			model := &failingFirstInferModel{Client: h.model, fail: tc.fail}
			h.worker.cfg.Model = model
			signs := newFrameSignCounter(t, h, event)
			h.worker.cfg.Signer = signs

			ctx, cancel := tc.attemptCtx()
			_, err := New(h.worker.cfg).HandleAssignmentFinalized(ctx, event)
			cancel()
			if err == nil {
				t.Fatal("first attempt succeeded although the engine failed")
			}
			if isSignedFramesRefusal(err) {
				t.Fatalf("engine failure reported as a signed-frames refusal: %v", err)
			}
			if signs.frames.Load() != 0 {
				t.Fatalf("frame signatures after a failed engine call = %d, want 0", signs.frames.Load())
			}
			if !evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamStartedKind(0)) ||
				!evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamAbortedKind(0)) {
				t.Fatal("attempt 0 must leave its started marker paired with a clean-abort record")
			}

			if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
				t.Fatalf("retry after a clean engine failure = %v, want success", err)
			}
			if model.calls.Load() != 2 || h.model.InferCalls != 1 || len(h.taskData.relays) != 1 {
				t.Fatalf("engine calls=%d generations=%d relays=%d, want 2 / 1 / 1", model.calls.Load(), h.model.InferCalls, len(h.taskData.relays))
			}
			if !evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamStartedKind(1)) ||
				evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamAbortedKind(1)) {
				t.Fatal("the delivering attempt must own started marker 1 and must not record an abort")
			}
		})
	}
}

// If the clean-abort record cannot be written the marker stays unpaired, and an
// unpaired marker is read as "may have signed": the task stops rather than
// trusting an abort nobody recorded.
func TestCleanAbortWriteFailureRefusesRegeneration(t *testing.T) {
	h := newHarness(t)
	enableEvidenceSchema(&h)
	event := finalizedTask()
	model := &failingFirstInferModel{Client: h.model, fail: func(context.Context) error { return errors.New("engine 503") }}
	h.worker.cfg.Model = model
	h.persistence.evidenceWriteError = func(record EvidenceRecord) error {
		if strings.HasPrefix(record.Kind, OutputStreamAbortedPrefix) {
			return errors.New("write abort record: no space left on device")
		}
		return nil
	}
	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err == nil {
		t.Fatal("first attempt succeeded although the engine failed")
	}
	if !evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamStartedKind(0)) ||
		evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamAbortedKind(0)) {
		t.Fatal("want started marker 0 on record and no abort record")
	}
	h.persistence.evidenceWriteError = nil
	_, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event)
	if !isSignedFramesRefusal(err) {
		t.Fatalf("retry with an unpaired marker = %v, want RegenerationForbidden(%s)", err, modelservice.FaultCodeOutputFramesAlreadySigned)
	}
	if model.calls.Load() != 1 || h.model.InferCalls != 0 || len(h.taskData.relays) != 0 {
		t.Fatalf("engine calls=%d generations=%d relays=%d, want the engine never asked again", model.calls.Load(), h.model.InferCalls, len(h.taskData.relays))
	}
}

// A started marker that could not be persisted means no restart could learn
// that this attempt signed, so it must not sign. It also must not write an
// abort record -- it does not own the attempt number -- and the number stays
// free for the next attempt.
func TestStartMarkerWriteFailureSignsNothingAndLeavesAttemptReusable(t *testing.T) {
	h := newHarness(t)
	enableEvidenceSchema(&h)
	event := finalizedTask()
	signs := newFrameSignCounter(t, h, event)
	h.worker.cfg.Signer = signs
	h.persistence.evidenceWriteError = func(record EvidenceRecord) error {
		if strings.HasPrefix(record.Kind, OutputStreamStartedPrefix) {
			return errors.New("write started marker: input/output error")
		}
		return nil
	}
	_, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event)
	if err == nil || !strings.Contains(err.Error(), "start marker was not persisted") {
		t.Fatalf("attempt with an unwritable marker = %v, want the marker error", err)
	}
	if signs.frames.Load() != 0 || len(h.taskData.relays) != 0 {
		t.Fatalf("frame signatures=%d relays=%d with no durable marker, want 0 / 0", signs.frames.Load(), len(h.taskData.relays))
	}
	if evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamStartedKind(0)) ||
		evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamAbortedKind(0)) {
		t.Fatal("a failed marker write must leave neither record")
	}
	h.persistence.evidenceWriteError = nil
	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
		t.Fatalf("retry once the marker can be written = %v, want success", err)
	}
	if !evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamStartedKind(0)) || len(h.taskData.relays) != 1 {
		t.Fatal("the retry must reuse attempt number 0 and deliver")
	}
}

// markerGatedPersistence holds the started-marker write until release is
// closed, and reports when the write was entered.
type markerGatedPersistence struct {
	Persistence
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (p *markerGatedPersistence) WriteEvidence(ctx context.Context, record EvidenceRecord) error {
	if strings.HasPrefix(record.Kind, OutputStreamStartedPrefix) {
		p.once.Do(func() { close(p.entered) })
		<-p.release
	}
	return p.Persistence.WriteEvidence(ctx, record)
}

// The marker write runs beside the generation request (newOutputRecorder
// returns while it is still in flight), and the first frame is neither signed
// nor sent until it has landed.
func TestFirstFrameSignatureWaitsForStartMarker(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	signs := newFrameSignCounter(t, h, event)
	h.worker.cfg.Signer = signs
	gated := &markerGatedPersistence{Persistence: h.persistence, entered: make(chan struct{}), release: make(chan struct{})}
	h.worker.cfg.Persistence = gated
	data := &observedTaskData{recordingTaskData: h.taskData}
	h.worker.cfg.TaskData = data
	var sent atomic.Int32
	data.onSend = func(builderclient.OutputChunk) error { sent.Add(1); return nil }

	recorder, err := h.worker.newOutputRecorder(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.release()
	// newOutputRecorder has returned -- the caller is free to dispatch the
	// engine request -- while the marker is still unwritten.
	select {
	case <-gated.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("started marker write never began")
	}
	if evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamStartedKind(0)) {
		t.Fatal("marker already durable; the test did not hold the write")
	}
	recorder.awaitOpen()

	observed := make(chan error, 1)
	go func() {
		observed <- recorder.ObserveInferFrame(context.Background(), textFrame(event, "first-frame-text"))
	}()
	select {
	case err := <-observed:
		t.Fatalf("first frame went through (err=%v) before the started marker was durable", err)
	case <-time.After(100 * time.Millisecond):
	}
	if signs.frames.Load() != 0 || sent.Load() != 0 {
		t.Fatalf("frame signatures=%d sent chunks=%d while the marker is unwritten, want 0 / 0", signs.frames.Load(), sent.Load())
	}

	close(gated.release)
	select {
	case err := <-observed:
		if err != nil {
			t.Fatalf("first frame after the marker landed = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first frame still held after the marker landed")
	}
	if signs.frames.Load() != 1 || recorder.frameCount() != 1 || sent.Load() != 1 {
		t.Fatalf("frame signatures=%d frames=%d sent=%d after the marker landed, want 1 / 1 / 1", signs.frames.Load(), recorder.frameCount(), sent.Load())
	}
}

// A first frame that is still waiting for the marker when the attempt is
// cancelled is not signed, and the attempt still ends as a clean abort.
func TestCancelledWhileWaitingForStartMarkerSignsNothing(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	signs := newFrameSignCounter(t, h, event)
	h.worker.cfg.Signer = signs
	gated := &markerGatedPersistence{Persistence: h.persistence, entered: make(chan struct{}), release: make(chan struct{})}
	h.worker.cfg.Persistence = gated

	ctx, cancel := context.WithCancel(context.Background())
	recorder, err := h.worker.newOutputRecorder(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	<-gated.entered
	recorder.awaitOpen()
	observed := make(chan error, 1)
	go func() { observed <- recorder.ObserveInferFrame(ctx, textFrame(event, "first-frame-text")) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	if err := <-observed; err == nil || !errors.Is(err, context.Canceled) {
		t.Fatalf("frame observed under a cancelled attempt = %v, want context.Canceled", err)
	}
	released := make(chan struct{})
	go func() { recorder.release(); close(released) }()
	// release must wait for the marker write's outcome before it can decide.
	select {
	case <-released:
		t.Fatal("release returned before the marker write's outcome was known")
	case <-time.After(50 * time.Millisecond):
	}
	close(gated.release)
	<-released
	if signs.frames.Load() != 0 {
		t.Fatalf("frame signatures = %d, want 0", signs.frames.Load())
	}
	if !evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamStartedKind(0)) ||
		!evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamAbortedKind(0)) {
		t.Fatal("a cancelled attempt that never signed must pair its marker with an abort record")
	}
	if _, err := h.worker.nextOutputStreamAttempt(context.Background(), event.TaskID); err != nil {
		t.Fatalf("next attempt after a clean cancel = %v, want allowed", err)
	}
}

// A process that dies with its marker durable never gets to say whether it
// signed. The restart cannot tell that case from "frame 0 is on the wire", so
// it refuses -- even though here nothing was signed. This is the conservative
// side of the invariant, not an accident.
func TestProcessDeathWithDurableMarkerRefusesRegenerationEvenIfNothingWasSigned(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	recorder, err := h.worker.newOutputRecorder(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	<-recorder.startDone
	if recorder.startErr != nil {
		t.Fatal(recorder.startErr)
	}
	// No release: the process is gone. Only its stream-open goroutine is
	// reaped so the test leaves nothing running.
	recorder.cancelOpen()
	recorder.awaitOpen()
	_, _ = recorder.stopPersistence()

	if _, err := New(h.worker.cfg).newOutputRecorder(context.Background(), event); !isSignedFramesRefusal(err) {
		t.Fatalf("restart with an unpaired marker = %v, want RegenerationForbidden(%s)", err, modelservice.FaultCodeOutputFramesAlreadySigned)
	}
}

// A recorder that has declared itself clean can never sign afterwards, and one
// that obtained a signature can never declare itself clean.
func TestCleanAbortAndSigningExcludeEachOther(t *testing.T) {
	t.Run("sealed recorder refuses to sign", func(t *testing.T) {
		h := newHarness(t)
		event := finalizedTask()
		signs := newFrameSignCounter(t, h, event)
		h.worker.cfg.Signer = signs
		recorder, err := h.worker.newOutputRecorder(context.Background(), event)
		if err != nil {
			t.Fatal(err)
		}
		recorder.awaitOpen()
		recorder.release()
		if !evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamAbortedKind(0)) {
			t.Fatal("clean release wrote no abort record")
		}
		if err := recorder.ObserveInferFrame(context.Background(), textFrame(event, "first-frame-text")); err == nil {
			t.Fatal("a recorder that recorded a clean abort signed a frame")
		}
		if signs.frames.Load() != 0 {
			t.Fatalf("frame signatures after clean abort = %d, want 0", signs.frames.Load())
		}
	})
	t.Run("signed recorder records no abort", func(t *testing.T) {
		h := newHarness(t)
		event := finalizedTask()
		recorder, err := h.worker.newOutputRecorder(context.Background(), event)
		if err != nil {
			t.Fatal(err)
		}
		recorder.awaitOpen()
		if err := recorder.ObserveInferFrame(context.Background(), textFrame(event, "first-frame-text")); err != nil {
			t.Fatal(err)
		}
		// The frame journal is deliberately lost, as in a crash before the
		// first batch flush: only the marker can stop the next attempt.
		h.persistence.mu.Lock()
		h.persistence.evidenceWriteError = func(record EvidenceRecord) error {
			if strings.HasPrefix(record.Kind, OutputStreamFramePrefix) {
				return errors.New("frame journal lost")
			}
			return nil
		}
		kept := h.persistence.evidence[:0]
		for _, record := range h.persistence.evidence {
			if !strings.HasPrefix(record.Kind, OutputStreamFramePrefix) {
				kept = append(kept, record)
			}
		}
		h.persistence.evidence = kept
		h.persistence.mu.Unlock()
		recorder.release()
		if evidenceKindExists(t, h.persistence, event.TaskID, OutputStreamAbortedKind(0)) {
			t.Fatal("an attempt that signed a frame recorded a clean abort")
		}
		if _, err := New(h.worker.cfg).newOutputRecorder(context.Background(), event); !isSignedFramesRefusal(err) {
			t.Fatalf("attempt after a signed, unjournaled frame = %v, want RegenerationForbidden", err)
		}
	})
}

// Synchronous persistence journals each frame before sending it, exactly as the
// baseline does, so it writes no marker and an engine failure is retried as the
// baseline retries it. It still honours an unpaired marker left by an earlier
// asynchronous attempt (the switch may be flipped between restarts).
func TestSynchronousPersistenceWritesNoMarkerButHonoursAnUnpairedOne(t *testing.T) {
	syncOnly := false
	t.Run("engine failure then retry", func(t *testing.T) {
		h := newHarness(t)
		enableEvidenceSchema(&h)
		h.worker.cfg.AsyncFramePersistence = &syncOnly
		event := finalizedTask()
		model := &failingFirstInferModel{Client: h.model, fail: func(context.Context) error { return errors.New("engine 503") }}
		h.worker.cfg.Model = model
		if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err == nil {
			t.Fatal("first attempt succeeded although the engine failed")
		}
		if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
			t.Fatalf("synchronous-mode retry after engine failure = %v, want success", err)
		}
		h.persistence.mu.Lock()
		defer h.persistence.mu.Unlock()
		for _, record := range h.persistence.evidence {
			if strings.HasPrefix(record.Kind, OutputStreamStartedPrefix) || strings.HasPrefix(record.Kind, OutputStreamAbortedPrefix) {
				t.Fatalf("synchronous persistence wrote %s", record.Kind)
			}
		}
		if len(h.taskData.relays) != 1 {
			t.Fatalf("relays = %d, want 1", len(h.taskData.relays))
		}
	})
	t.Run("unpaired asynchronous marker still refuses", func(t *testing.T) {
		h := newHarness(t)
		event := finalizedTask()
		if err := h.persistence.WriteEvidence(context.Background(), EvidenceRecord{TaskID: event.TaskID, Kind: OutputStreamStartedKind(0), Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		h.worker.cfg.AsyncFramePersistence = &syncOnly
		if _, err := New(h.worker.cfg).newOutputRecorder(context.Background(), event); !isSignedFramesRefusal(err) {
			t.Fatalf("synchronous attempt over an unpaired marker = %v, want RegenerationForbidden", err)
		}
	})
	t.Run("legacy unnumbered marker refuses", func(t *testing.T) {
		h := newHarness(t)
		event := finalizedTask()
		if err := h.persistence.WriteEvidence(context.Background(), EvidenceRecord{TaskID: event.TaskID, Kind: legacyOutputStreamStartedKind, Data: []byte(`{}`)}); err != nil {
			t.Fatal(err)
		}
		if _, err := New(h.worker.cfg).newOutputRecorder(context.Background(), event); !isSignedFramesRefusal(err) {
			t.Fatalf("attempt over the legacy marker = %v, want RegenerationForbidden", err)
		}
	})
}

// On the real write-once store, across reopen: a clean abort lets the next
// process generate under attempt 1; a second recorder that picked an attempt
// number another recorder owns cannot sign and cannot record an abort over it;
// and an attempt that signed after an earlier clean abort is still refused.
func TestAttemptMarkersOnRealStoreAcrossRestart(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	kvDir := filepath.Join(t.TempDir(), "cortex.kv")
	evDir := filepath.Join(t.TempDir(), "evidence")
	facts := workerTestServedTaskFacts(event.TaskID)
	scopeHash := codec.Hash(layout.DispatchEvidenceScope(
		layout.StoredHash(codec.Hash(facts.AcceptedTaskHash)),
		layout.StoredHash(h.worker.cfg.DispatchTicketHash),
	))
	open := func() (*diskBackedCrashTestPersistence, func()) {
		t.Helper()
		db, err := store.Open(context.Background(), kvDir)
		if err != nil {
			t.Fatal(err)
		}
		ev, err := evidence.NewStore(evDir, db)
		if err != nil {
			_ = db.Close()
			t.Fatal(err)
		}
		return &diskBackedCrashTestPersistence{recordingPersistence: &recordingPersistence{}, evStore: ev, scopeHash: scopeHash, sessionID: event.SessionID},
			func() {
				if err := db.Close(); err != nil {
					t.Fatal(err)
				}
			}
	}
	workerOn := func(p Persistence) *Worker {
		cfg := h.worker.cfg
		cfg.Persistence = p
		return New(cfg)
	}

	// Process 1: attempt 0 ends without a frame.
	disk, closeDisk := open()
	first, err := workerOn(disk).newOutputRecorder(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	first.awaitOpen()
	first.release()
	closeDisk()

	// Process 2: attempt 1 is allowed.
	disk, closeDisk = open()
	if !evidenceKindExists(t, disk, event.TaskID, OutputStreamStartedKind(0)) || !evidenceKindExists(t, disk, event.TaskID, OutputStreamAbortedKind(0)) {
		t.Fatal("attempt 0's pair is not durable across reopen")
	}
	blockFrames := make(chan struct{})
	disk.blockCh = blockFrames
	w2 := workerOn(disk)
	ctx2, cancel2 := context.WithCancel(context.Background())
	second, err := w2.newOutputRecorder(ctx2, event)
	if err != nil {
		t.Fatalf("attempt after a durable clean abort = %v, want allowed", err)
	}
	if second.startAttempt != 1 {
		t.Fatalf("attempt number = %d, want 1", second.startAttempt)
	}
	second.awaitOpen()

	// A recorder that wrongly believes attempt 1 is free: its marker carries a
	// different nonce, the store refuses it, and it can neither sign nor abort.
	<-second.startDone
	if second.startErr != nil {
		t.Fatal(second.startErr)
	}
	intruder := &outputStreamRecorder{w: w2, ctx: context.Background(), event: event, taskHash: second.taskHash, mmr: second.mmr.Clone(), asyncPersistence: true}
	if err := intruder.beginStartMarker(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	<-intruder.startDone
	if !errors.Is(intruder.startErr, evidence.ErrLocalArtifactConflict) {
		t.Fatalf("second owner of attempt 1: marker write = %v, want ErrLocalArtifactConflict", intruder.startErr)
	}
	if err := intruder.beginFrameSigning(context.Background()); err == nil {
		t.Fatal("a recorder that does not own its attempt number was allowed to sign")
	}
	intruder.abortCleanly()
	if evidenceKindExists(t, disk, event.TaskID, OutputStreamAbortedKind(1)) {
		t.Fatal("a recorder that does not own attempt 1 recorded an abort over it")
	}

	// Attempt 1 signs frame 0; the frame never reaches the journal (the batch
	// write is held, then the attempt's context dies), and the process ends.
	if err := second.ObserveInferFrame(ctx2, textFrame(event, "first-frame-text")); err != nil {
		t.Fatal(err)
	}
	cancel2()
	second.release()
	closeDisk()

	// Process 3: zero frames on disk, attempt 1 unpaired -> refused.
	disk, closeDisk = open()
	defer closeDisk()
	if frames, err := disk.OutputStreamFrames(context.Background(), event.TaskID); err != nil || len(frames) != 0 {
		t.Fatalf("journaled frames = %d (err=%v), want 0", len(frames), err)
	}
	if evidenceKindExists(t, disk, event.TaskID, OutputStreamAbortedKind(1)) {
		t.Fatal("an attempt that signed recorded a clean abort")
	}
	if _, err := workerOn(disk).newOutputRecorder(context.Background(), event); !isSignedFramesRefusal(err) {
		t.Fatalf("attempt after a signed, unjournaled frame = %v, want RegenerationForbidden", err)
	}
}
