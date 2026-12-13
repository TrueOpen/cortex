package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"sort"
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
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

type observedTaskData struct {
	*recordingTaskData
	onSend      func(builderclient.OutputChunk) error
	finishError error
	onFinish    func() error
	requests    []builderclient.OutputStreamRequest
	fins        []builderclient.OutputFin
}

func (c *observedTaskData) OpenTaskOutputStream(ctx context.Context, endpoint string, request builderclient.OutputStreamRequest) (builderclient.TaskOutputStream, error) {
	c.requests = append(c.requests, request)
	stream, err := c.recordingTaskData.OpenTaskOutputStream(ctx, endpoint, request)
	if err != nil {
		return nil, err
	}
	return &observedOutputStream{TaskOutputStream: stream, client: c}, nil
}

type observedOutputStream struct {
	builderclient.TaskOutputStream
	client *observedTaskData
}

func TestOutputFinIsSignedOncePersistedAndReused(t *testing.T) {
	for _, reason := range nodewire.SuccessfulFinishReasonsV1() {
		t.Run(fmt.Sprintf("reason-%d", reason), func(t *testing.T) {
			h := newHarness(t)
			randomized := &randomizedWorkerSigner{
				private: h.signer.private,
				address: h.worker.cfg.SignerAddress,
				keyRef:  h.worker.cfg.SignerKeyRef,
			}
			h.worker.cfg.Signer = randomized
			taskHash := codec.HashBytes([]byte("fin-task"))
			root := codec.HashBytes([]byte("fin-root"))
			first, err := h.worker.loadOrCreateOutputFin(context.Background(), "task-fin", taskHash, 7, root, reason)
			if err != nil {
				t.Fatal(err)
			}
			digest, err := nodewire.OutputFinSigningDigest(h.worker.cfg.ChainID, taskHash[:], h.worker.cfg.DispatchTicketHash[:], 7, root[:], reason)
			if err != nil {
				t.Fatal(err)
			}
			if err := signer.VerifyDigestSignature(h.worker.cfg.SignerPubkey, digest, first.WorkerSignature); err != nil {
				t.Fatal(err)
			}
			second, err := h.worker.loadOrCreateOutputFin(context.Background(), "task-fin", taskHash, 7, root, reason)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first.WorkerSignature, second.WorkerSignature) || randomized.countDigest(digest) != 1 {
				t.Fatal("Fin retry was re-signed instead of replaying the persisted signature")
			}
			stored, err := h.persistence.ReadArtifact(context.Background(), "task-fin", OutputStreamFinKind)
			if err != nil || len(stored) == 0 {
				t.Fatalf("persisted Fin missing: %v", err)
			}
		})
	}
}

func TestOutputFinRecoveryRejectsTampering(t *testing.T) {
	for _, field := range []string{"task hash", "final seq", "root", "reason", "signature"} {
		t.Run(field, func(t *testing.T) {
			h := newHarness(t)
			taskHash := codec.HashBytes([]byte("fin-task"))
			root := codec.HashBytes([]byte("fin-root"))
			if _, err := h.worker.loadOrCreateOutputFin(context.Background(), "task-fin", taskHash, 7, root, nodewire.FinishReasonV1EosToken); err != nil {
				t.Fatal(err)
			}
			for index := range h.persistence.evidence {
				record := &h.persistence.evidence[index]
				if record.TaskID != "task-fin" || record.Kind != OutputStreamFinKind {
					continue
				}
				var fin signedOutputFin
				if err := json.Unmarshal(record.Data, &fin); err != nil {
					t.Fatal(err)
				}
				switch field {
				case "task hash":
					fin.TaskHash[0] ^= 1
				case "final seq":
					fin.FinalSeq++
				case "root":
					fin.OutputMMRRoot[0] ^= 1
				case "reason":
					fin.FinishReason = nodewire.FinishReasonV1StopSequence
				case "signature":
					fin.WorkerSignature[0] ^= 1
				}
				record.Data, _ = json.Marshal(fin)
			}
			if _, err := h.worker.loadOrCreateOutputFin(context.Background(), "task-fin", taskHash, 7, root, nodewire.FinishReasonV1EosToken); err == nil {
				t.Fatalf("tampered %s accepted", field)
			}
		})
	}
}

func (s *observedOutputStream) SendChunk(chunk builderclient.OutputChunk) error {
	if s.client.onSend != nil {
		if err := s.client.onSend(chunk); err != nil {
			return err
		}
	}
	return s.TaskOutputStream.SendChunk(chunk)
}

func (s *observedOutputStream) Finish(fin builderclient.OutputFin) (builderclient.OutputStreamResult, error) {
	fin.WorkerSignature = append([]byte(nil), fin.WorkerSignature...)
	s.client.fins = append(s.client.fins, fin)
	if s.client.onFinish != nil {
		if err := s.client.onFinish(); err != nil {
			return builderclient.OutputStreamResult{}, err
		}
	}
	if s.client.finishError != nil {
		return builderclient.OutputStreamResult{}, s.client.finishError
	}
	return s.TaskOutputStream.Finish(fin)
}

func TestWorkerStreamsPersistedSignedPrefixBeforeGenerationCompletes(t *testing.T) {
	const servedModel = "test/live-stream"
	const first = "first-frame-text"
	const tail = "tail"
	modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
	prefixSent := make(chan struct{})
	var generationComplete atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
			return
		}
		if request.URL.Path != "/v1/completions" {
			http.NotFound(w, request)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		writeFrame := func(text string, token int, final bool) {
			var finish any
			if final {
				finish = "stop"
			}
			payload, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
				"text": text, "finish_reason": finish, "prompt_token_ids": []int{42}, "token_ids": []int{token},
				"logprobs": map[string]any{"token_logprobs": []float64{-0.25}, "top_logprobs": []modelservice.TopLogprobRow{engineTopLogprobs(token, -0.25)}},
			}}})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
			w.(http.Flusher).Flush()
		}
		writeFrame(first, 7, false)
		select {
		case <-prefixSent:
		case <-request.Context().Done():
			return
		}
		writeFrame(tail, 8, true)
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		generationComplete.Store(true)
	}))
	defer server.Close()
	h, _, _ := generationBoundHarness(t, 8, modelID)
	enableEvidenceSchema(&h)
	event := finalizedTask()
	event.ModelID = modelID
	h.snapshotReader.seedFrom(event)
	service := modelservice.NewLocalService(server.URL, "live-stream", 1, 5*time.Second, time.Second)
	if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
		t.Fatal(err)
	}
	service.SetStreamInference(true)
	h.worker.cfg.Model, h.worker.cfg.ModelServiceID = service, "live-stream"
	data := &observedTaskData{recordingTaskData: h.taskData}
	h.worker.cfg.TaskData = data
	var firstSent sync.Once
	var sentChunks []builderclient.OutputChunk
	data.onSend = func(chunk builderclient.OutputChunk) error {
		sentChunks = append(sentChunks, cloneOutputChunk(chunk))
		facts := workerTestServedTaskFacts(event.TaskID)
		digest, err := nodewire.OutputChunkSigningDigest("chain-A", facts.AcceptedTaskHash, h.worker.cfg.DispatchTicketHash[:], chunk.Seq, chunk.MMRRoot[:])
		if err != nil {
			return err
		}
		if err := signer.VerifyDigestSignature(h.worker.cfg.SignerPubkey, digest, chunk.WorkerSignature); err != nil {
			return err
		}
		if chunk.Seq == 0 {
			if generationComplete.Load() {
				return errors.New("first signed frame arrived after generation completed")
			}
			firstSent.Do(func() { close(prefixSent) })
		}
		return nil
	}
	data.onFinish = func() error {
		// Crash-safety barrier invariant: every sent frame must be flushed and
		// durable in Persistence before Fin (and before SubmitInferReceipt).
		for _, chunk := range sentChunks {
			stored, err := h.persistence.ReadArtifact(context.Background(), event.TaskID, OutputStreamFrameKind(chunk.Seq))
			if err != nil {
				return fmt.Errorf("frame %d not durable before Fin: %w", chunk.Seq, err)
			}
			var durable builderclient.OutputChunk
			if err := json.Unmarshal(stored, &durable); err != nil {
				return err
			}
			if !reflect.DeepEqual(durable, chunk) {
				return errors.New("sent frame differs from durable bytes at Fin barrier")
			}
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	result, err := h.worker.HandleAssignmentFinalized(ctx, event)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := h.persistence.OutputStreamFrames(ctx, event.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 2 || string(frames[0].Text) != first || string(frames[1].Text) != tail || result.TaskDataReceipt.OutputLeafCount != 2 || result.TaskDataReceipt.GeneratedTokenCount != 2 {
		t.Fatalf("frames=%+v receipt=%+v", frames, result.TaskDataReceipt)
	}
	if len(data.fins) != 1 || data.fins[0].FinishReason != nodewire.FinishReasonV1EosToken {
		t.Fatalf("signed Fin=%+v", data.fins)
	}
	finFacts := workerTestServedTaskFacts(event.TaskID)
	finDigest, err := nodewire.OutputFinSigningDigest(h.worker.cfg.ChainID, finFacts.AcceptedTaskHash, h.worker.cfg.DispatchTicketHash[:], frames[1].Seq, frames[1].MMRRoot[:], data.fins[0].FinishReason)
	if err != nil {
		t.Fatal(err)
	}
	if err := signer.VerifyDigestSignature(h.worker.cfg.SignerPubkey, finDigest, data.fins[0].WorkerSignature); err != nil {
		t.Fatal(err)
	}
	if len(h.builder.ValidatedPackages) != 1 || !reflect.DeepEqual(h.builder.ValidatedPackages[0].OutputChunkLengths, []uint64{uint64(len(first)), uint64(len(tail))}) {
		t.Fatal("output package lost exact streamed frame lengths")
	}
}

// TestWorkerFinFailureReplaysOriginalSignedFramesWithoutRegeneration also pins
// the ADR-0027 ordering: the Fin is delivered BEFORE the receipt is relayed, so
// a receipt in a Builder's hands always has a Fin behind it.
//
// This test used to assert the opposite -- "Fin failure must allow receipt relay
// while holding object finalization" -- which left a refused Fin with the
// receipt already relayed, a state nothing downstream can tell apart from a
// Worker that never finished.
func TestWorkerFinFailureReplaysOriginalSignedFramesWithoutRegeneration(t *testing.T) {
	h := newHarness(t)
	enableEvidenceSchema(&h)
	data := &observedTaskData{recordingTaskData: h.taskData, finishError: builderclient.Retryable(errors.New("Fin unavailable"))}
	data.onFinish = func() error {
		if len(h.taskData.relays) != 0 {
			return errors.New("receipt was relayed before the Fin")
		}
		return nil
	}
	h.worker.cfg.TaskData = data
	event := finalizedTask()
	if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err == nil || !builderclient.IsRetryable(err) {
		t.Fatalf("Fin failure=%v", err)
	}
	// Nothing reached the Builder: the Fin is what failed, and the receipt is
	// behind it. The retry below is what delivers both.
	if len(h.taskData.relays) != 0 || len(h.taskData.uploads) != 0 {
		t.Fatal("a refused Fin must hold the receipt back, not leave it relayed")
	}
	frames, err := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
	if err != nil || len(frames) == 0 {
		t.Fatalf("signed journal missing: %v", err)
	}
	before, _ := json.Marshal(frames)
	data.finishError = nil
	result, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	if h.model.InferCalls != 1 || len(data.requests) < 2 {
		t.Fatalf("model calls=%d stream attempts=%d", h.model.InferCalls, len(data.requests))
	}
	replayed, _ := json.Marshal(data.requests[len(data.requests)-1].ReplayChunks)
	if !bytes.Equal(before, replayed) {
		t.Fatal("resume changed signed frame bytes")
	}
	if result.TaskDataReceipt.OutputLeafCount != uint64(len(frames)) || len(h.persistence.confirmations) != 3 {
		t.Fatal("resumed finalization lost receipt or storage facts")
	}
	// One relay, not two: the first attempt never got past the Fin, so the
	// receipt went out exactly once, on the retry that delivered the Fin.
	if len(h.taskData.relays) != 1 {
		t.Fatalf("receipt relays=%d, want exactly the one the successful retry sent", len(h.taskData.relays))
	}
	if len(data.fins) != 2 || !reflect.DeepEqual(data.fins[0], data.fins[1]) {
		t.Fatal("Fin retry changed the persisted terminal frame")
	}
}

func TestWorkerRecoveryRejectsTamperedSignedFrames(t *testing.T) {
	for _, change := range []string{"text", "sequence", "signature", "attachment"} {
		t.Run(change, func(t *testing.T) {
			h := newHarness(t)
			event := finalizedTask()
			receipt := h.seedPreparedOutput(t, event)
			for index := range h.persistence.evidence {
				record := &h.persistence.evidence[index]
				if !strings.HasPrefix(record.Kind, OutputStreamFramePrefix) {
					continue
				}
				var chunk builderclient.OutputChunk
				if err := json.Unmarshal(record.Data, &chunk); err != nil {
					t.Fatal(err)
				}
				switch change {
				case "text":
					chunk.Text[0] ^= 1
				case "sequence":
					chunk.Seq++
				case "signature":
					chunk.WorkerSignature[0] ^= 1
				case "attachment":
					chunk.Attachment = []byte{1}
				}
				record.Data, _ = json.Marshal(chunk)
			}
			commit, err := receiptCommit(receipt)
			if err != nil {
				t.Fatal(err)
			}
			if err := h.worker.ensureOutputStreamStored(context.Background(), event, commit); err == nil {
				t.Fatal("accepted tampered signed frame journal")
			}
		})
	}
}

func TestOutputStreamRecorderEnforcesLimitsBeforeSigningExtraFrames(t *testing.T) {
	for _, test := range []struct {
		name       string
		maxBytes   uint64
		maxLeaves  uint64
		chunks     []string
		wantFrames int
	}{
		{"byte limit", 4, 100, []string{"too-long"}, 0},
		// The second frame has to reach seq 1's own minimum before the recorder
		// tries to sign it, which is what the leaf limit is being checked ahead of.
		{"leaf limit", 100, 1, []string{"first-frame-text", "second-frame-text-that-is-longer"}, 1},
		{"invalid UTF-8", 100, 100, []string{string([]byte{0xff})}, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			h := newHarness(t)
			h.worker.cfg.MaxOutputBytes = test.maxBytes
			h.worker.cfg.StreamLimits.MaxOutputMMRLeaves = test.maxLeaves
			event := finalizedTask()
			recorder, err := h.worker.newOutputRecorder(context.Background(), event)
			if err != nil {
				t.Fatal(err)
			}
			// The stream opens beside the generation; these tests drive the
			// recorder directly and want it up before the first frame.
			recorder.awaitOpen()
			defer recorder.release()
			for _, text := range test.chunks {
				err = recorder.ObserveInferFrame(context.Background(), modelservice.InferStreamFrame{TaskID: event.TaskID, RequestID: "infer-" + event.TaskID, TextDelta: text})
			}
			if err == nil {
				t.Fatal("accepted stream outside protocol limits")
			}
			frames, readErr := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
			if readErr != nil || len(frames) != test.wantFrames {
				t.Fatalf("frames=%d err=%v", len(frames), readErr)
			}
			if len(h.taskData.relays) != 0 {
				t.Fatal("invalid stream released availability")
			}
		})
	}
}

func TestWorkerFinalizesAndRecoversEmptyOutputAsOneSignedLeaf(t *testing.T) {
	const servedModel = "test/empty-output"
	modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
	var inferCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if request.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
			return
		}
		if request.URL.Path != "/v1/completions" {
			http.NotFound(w, request)
			return
		}
		inferCalls.Add(1)
		// EOS first: vLLM reports the EOS token id as the one generated token
		// and renders no text for it, so the output is empty (an EOS finish
		// needs at least one token).
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{
			"text": "", "finish_reason": "stop", "prompt_token_ids": []int{42}, "token_ids": []int{2},
			"logprobs": map[string]any{"token_logprobs": []float64{-0.1}, "top_logprobs": []modelservice.TopLogprobRow{engineTopLogprobs(2, -0.1)}},
		}}})
	}))
	defer server.Close()
	h, _, _ := generationBoundHarness(t, 8, modelID)
	enableEvidenceSchema(&h)
	event := finalizedTask()
	event.ModelID = modelID
	h.snapshotReader.seedFrom(event)
	service := modelservice.NewLocalService(server.URL, "empty-output", 1, 5*time.Second, time.Second)
	if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
		t.Fatal(err)
	}
	service.SetStreamInference(false)
	h.worker.cfg.Model, h.worker.cfg.ModelServiceID = service, "empty-output"
	result, err := h.worker.HandleAssignmentFinalized(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
	if err != nil || len(frames) != 1 || frames[0].Seq != 0 || len(frames[0].Text) != 0 || len(frames[0].WorkerSignature) != 64 {
		t.Fatalf("empty output journal=%+v error=%v", frames, err)
	}
	if result.TaskDataReceipt.OutputSizeBytes != 0 || result.TaskDataReceipt.GeneratedTokenCount != 1 || result.TaskDataReceipt.OutputLeafCount != 1 || result.TaskDataReceipt.OutputHash != frames[0].MMRRoot.String() {
		t.Fatalf("empty receipt=%+v", result.TaskDataReceipt)
	}
	if len(h.persistence.confirmations) != 3 || len(h.taskData.FinalizedTaskResults) != 2 {
		t.Fatal("empty output was not finalized")
	}
	recovered, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	if inferCalls.Load() != 1 || !reflect.DeepEqual(recovered.TaskDataReceipt, result.TaskDataReceipt) || len(h.taskData.FinalizedTaskResults) != 2 {
		t.Fatal("empty-output recovery reran generation or changed finalized receipt")
	}
}

type transientArtifactModel struct {
	modelservice.Client
	kind   string
	failed bool
}

func (m *transientArtifactModel) FetchArtifact(ctx context.Context, request modelservice.FetchArtifactRequest) (modelservice.Artifact, error) {
	if !m.failed && strings.HasPrefix(request.RequestID, "fetch-"+m.kind+"-") {
		m.failed = true
		return modelservice.Artifact{}, builderclient.Retryable(errors.New("artifact temporarily unavailable"))
	}
	return m.Client.FetchArtifact(ctx, request)
}

func TestWorkerRetriesCompletedGenerationArtifactReadsWithoutResigningPrefix(t *testing.T) {
	for _, kind := range []string{"output", "token_ids", "position_values"} {
		t.Run(kind, func(t *testing.T) {
			h := newHarness(t)
			enableEvidenceSchema(&h)
			h.worker.cfg.Model = &transientArtifactModel{Client: h.model, kind: kind}
			event := finalizedTask()
			if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err == nil || !builderclient.IsRetryable(err) {
				t.Fatalf("initial fetch error=%v", err)
			}
			frames, err := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
			if err != nil || len(frames) == 0 {
				t.Fatalf("initial signed prefix missing: %v", err)
			}
			original, _ := json.Marshal(frames)
			if _, err := h.persistence.ReadArtifact(context.Background(), event.TaskID, "worker-model-result"); err != nil {
				t.Fatal("completed model response was not checkpointed")
			}
			if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err != nil {
				t.Fatal(err)
			}
			recovered, err := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
			if err != nil {
				t.Fatal(err)
			}
			after, _ := json.Marshal(recovered)
			if h.model.InferCalls != 1 || !bytes.Equal(original, after) || len(h.persistence.confirmations) != 3 {
				t.Fatal("artifact retry reran generation or changed signed frames")
			}
		})
	}
}

type interruptedModel struct{ modelservice.Client }

func (m interruptedModel) Infer(ctx context.Context, request modelservice.InferRequest) (modelservice.InferResponse, error) {
	response, err := m.Client.Infer(ctx, request)
	if err != nil {
		return response, err
	}
	return response, errors.New("generation interrupted before successful response")
}

func TestWorkerNeverRegeneratesInterruptedSignedOutput(t *testing.T) {
	h := newHarness(t)
	enableEvidenceSchema(&h)
	h.worker.cfg.Model = interruptedModel{Client: h.model}
	event := finalizedTask()
	if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err == nil {
		t.Fatal("interrupted generation accepted")
	}
	if _, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event); err == nil || !strings.Contains(err.Error(), "signing output frames") {
		t.Fatalf("interrupted prefix retry=%v", err)
	}
	if h.model.InferCalls != 1 || len(h.taskData.relays) != 0 {
		t.Fatal("interrupted signed output was regenerated or relayed")
	}
}

func TestOutputRecorderRecoversCompletedUnsignedTail(t *testing.T) {
	h := newHarness(t)
	event := finalizedTask()
	recorder, err := h.worker.newOutputRecorder(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	// The stream opens beside the generation; these tests drive the
	// recorder directly and want it up before the first frame.
	recorder.awaitOpen()
	for _, text := range []string{"first-frame-text", "tail"} {
		if err := recorder.ObserveInferFrame(context.Background(), modelservice.InferStreamFrame{TaskID: event.TaskID, RequestID: "infer-" + event.TaskID, TextDelta: text}); err != nil {
			t.Fatal(err)
		}
	}
	original, _ := json.Marshal(recorder.frames[0])
	saved := completedModelInference{TaskHash: recorder.taskHash, FrameCount: uint64(len(recorder.frames)), Pending: recorder.pending, ObservedBytes: recorder.total}
	_ = recorder.stream.Close()
	restored, err := h.worker.resumeOutputRecorder(context.Background(), event, saved)
	if err != nil {
		t.Fatal(err)
	}
	lengths, err := restored.finish(context.Background(), []byte("first-frame-texttail"), 0)
	if err != nil {
		t.Fatal(err)
	}
	after, _ := json.Marshal(restored.frames[0])
	if !bytes.Equal(original, after) || !reflect.DeepEqual(lengths, []uint64{16, 4}) || string(restored.frames[1].Text) != "tail" {
		t.Fatal("completed-generation recovery changed the signed prefix or tail boundary")
	}
}

// failingSecondFrameSigner fails the second output frame signature. The
// stream header is told apart by its digest, not by call order: it is signed
// on its own goroutine, concurrently with the frames.
type failingSecondFrameSigner struct {
	signer.DigestSigner
	header codec.Hash // the OutputStreamHeaderV2 signing digest
	frames atomic.Int32
}

func newFailingSecondFrameSigner(t *testing.T, h harness, event chainclient.AssignmentFinalized, inner signer.DigestSigner) *failingSecondFrameSigner {
	t.Helper()
	facts, err := h.worker.taskFacts(context.Background(), event.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	header, err := builderclient.OutputStreamHeaderDigest(h.worker.cfg.ChainID, codec.Hash(facts.AcceptedTaskHash).String(), h.worker.cfg.DispatchTicketHash)
	if err != nil {
		t.Fatal(err)
	}
	return &failingSecondFrameSigner{DigestSigner: inner, header: header}
}

func (s *failingSecondFrameSigner) SignDigest(ctx context.Context, request signer.DigestRequest) ([]byte, error) {
	if request.Digest != s.header && s.frames.Add(1) == 2 {
		return nil, signer.ErrRetryable
	}
	return s.DigestSigner.SignDigest(ctx, request)
}

func TestWorkerCompletesGenerationAfterDeferredFrameFailureAndResumesSuffix(t *testing.T) {
	for _, failure := range []string{"signer", "journal"} {
		t.Run(failure, func(t *testing.T) {
			const servedModel = "test/deferred-frame"
			parts := []string{"first-frame-text", "second-frame-two", "third-frame-tail"}
			modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
			var calls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				if request.URL.Path == "/v1/models" {
					_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
					return
				}
				if request.URL.Path != "/v1/completions" {
					http.NotFound(w, request)
					return
				}
				calls.Add(1)
				w.Header().Set("Content-Type", "text/event-stream")
				for index, part := range parts {
					var finish any
					if index == len(parts)-1 {
						finish = "stop"
					}
					payload, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
						"text": part, "finish_reason": finish, "prompt_token_ids": []int{42}, "token_ids": []int{index + 7},
						"logprobs": map[string]any{"token_logprobs": []float64{-0.25}, "top_logprobs": []modelservice.TopLogprobRow{engineTopLogprobs(index+7, -0.25)}},
					}}})
					_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
					w.(http.Flusher).Flush()
				}
				_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
			}))
			defer server.Close()
			h, _, _ := generationBoundHarness(t, 8, modelID)
			enableEvidenceSchema(&h)
			event := finalizedTask()
			event.ModelID = modelID
			h.snapshotReader.seedFrom(event)
			service := modelservice.NewLocalService(server.URL, "deferred-frame", 1, 5*time.Second, time.Second)
			if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
				t.Fatal(err)
			}
			service.SetStreamInference(true)
			h.worker.cfg.Model, h.worker.cfg.ModelServiceID = service, "deferred-frame"
			if failure == "signer" {
				h.worker.cfg.Signer = newFailingSecondFrameSigner(t, h, event, h.signer)
			} else {
				h.persistence.evidenceWriteError = func(record EvidenceRecord) error {
					if record.Kind == OutputStreamFrameKind(1) {
						return errors.New("journal temporarily unavailable")
					}
					return nil
				}
			}
			if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err == nil {
				t.Fatal("deferred frame failure was not reported")
			}
			frames, err := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
			if err != nil || len(frames) != 1 {
				t.Fatalf("failed emission advanced journal: %+v %v", frames, err)
			}
			original, _ := json.Marshal(frames[0])
			completedBytes, err := h.persistence.ReadArtifact(context.Background(), event.TaskID, "worker-model-result")
			if err != nil {
				t.Fatal(err)
			}
			var completed completedModelInference
			if err := json.Unmarshal(completedBytes, &completed); err != nil {
				t.Fatal(err)
			}
			if completed.FrameCount != 1 || string(completed.Pending) != parts[1]+parts[2] || completed.ObservedBytes != uint64(len(strings.Join(parts, ""))) {
				t.Fatalf("completed generation lost unsigned suffix: %+v", completed)
			}
			h.worker.cfg.Signer = h.signer
			h.persistence.evidenceWriteError = nil
			result, err := New(h.worker.cfg).HandleAssignmentFinalized(context.Background(), event)
			if err != nil {
				t.Fatal(err)
			}
			resumed, err := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
			if err != nil || len(resumed) != 2 {
				t.Fatalf("resumed frames=%+v error=%v", resumed, err)
			}
			after, _ := json.Marshal(resumed[0])
			if calls.Load() != 1 || !bytes.Equal(original, after) || string(resumed[1].Text) != parts[1]+parts[2] || result.TaskDataReceipt.OutputLeafCount != 2 {
				t.Fatal("recovery regenerated or changed signed output")
			}
		})
	}
}

// TestWorkerStreamsBeforeDiskFlushAndBlocksReceiptUntilFlushCompletes proves
// both halves of D4.2:
//  1.SendChunk fires on the live stream immediately without waiting for slow
//    disk persistence (WriteEvidence blocked on persistGate);
//  2.Neither Fin nor SubmitInferReceipt can proceed until the background
//    batch-persistence worker finishes flushing every frame to storage.
func TestWorkerStreamsBeforeDiskFlushAndBlocksReceiptUntilFlushCompletes(t *testing.T) {
	const servedModel = "test/async-persist"
	modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
			return
		}
		if request.URL.Path != "/v1/completions" {
			http.NotFound(w, request)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for idx, part := range []string{"first-frame-text", "second-frame-text-that-is-32-b!!"} {
			var finish any
			if idx == 1 {
				finish = "stop"
			}
			payload, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
				"text": part, "finish_reason": finish, "prompt_token_ids": []int{42}, "token_ids": []int{idx + 7},
				"logprobs": map[string]any{"token_logprobs": []float64{-0.25}, "top_logprobs": []modelservice.TopLogprobRow{engineTopLogprobs(idx+7, -0.25)}},
			}}})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
			w.(http.Flusher).Flush()
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	h, _, _ := generationBoundHarness(t, 8, modelID)
	enableEvidenceSchema(&h)
	event := finalizedTask()
	event.ModelID = modelID
	h.snapshotReader.seedFrom(event)
	service := modelservice.NewLocalService(server.URL, "async-persist", 1, 5*time.Second, time.Second)
	if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
		t.Fatal(err)
	}
	service.SetStreamInference(true)
	h.worker.cfg.Model, h.worker.cfg.ModelServiceID = service, "async-persist"

	persistEntered := make(chan struct{})
	var persistOnce sync.Once
	persistRelease := make(chan struct{})
	h.persistence.evidenceWriteError = func(record EvidenceRecord) error {
		if strings.HasPrefix(record.Kind, OutputStreamFramePrefix) {
			persistOnce.Do(func() { close(persistEntered) })
			<-persistRelease
		}
		return nil
	}

	data := &observedTaskData{recordingTaskData: h.taskData}
	h.worker.cfg.TaskData = data
	bothFramesSent := make(chan struct{})
	var sentCount atomic.Int32
	var finReached atomic.Bool
	data.onSend = func(chunk builderclient.OutputChunk) error {
		if sentCount.Add(1) == 2 {
			close(bothFramesSent)
		}
		return nil
	}
	data.onFinish = func() error {
		finReached.Store(true)
		frames, err := h.persistence.OutputStreamFrames(context.Background(), event.TaskID)
		if err != nil || len(frames) != 2 {
			return fmt.Errorf("Fin reached before all 2 frames flushed: len=%d err=%v", len(frames), err)
		}
		return nil
	}

	done := make(chan error, 1)
	go func() {
		_, err := h.worker.HandleAssignmentFinalized(context.Background(), event)
		done <- err
	}()

	// Both frames must stream out to the Builder while disk persistence is still blocked.
	select {
	case <-bothFramesSent:
	case <-time.After(5 * time.Second):
		t.Fatal("SendChunk blocked waiting for disk persistence")
	}
	select {
	case <-persistEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("background persistence worker never started")
	}
	if finReached.Load() || len(h.taskData.relays) != 0 {
		t.Fatal("Fin or InferReceipt proceeded before background frame persistence flushed")
	}

	close(persistRelease)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HandleAssignmentFinalized = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HandleAssignmentFinalized did not complete after releasing persistence gate")
	}
	if !finReached.Load() || len(h.taskData.relays) != 1 {
		t.Fatalf("finReached=%v relays=%d, want Fin and 1 relayed receipt after flush", finReached.Load(), len(h.taskData.relays))
	}
}

// diskBackedCrashTestPersistence wraps recordingPersistence with a real
// PebbleDB store.Store + evidence.Store on disk for EvidenceRecord and
// OutputStreamFrames operations, so process crash/restart tests verify real
// filesystem fsync durability rather than in-memory slices.
type diskBackedCrashTestPersistence struct {
	*recordingPersistence
	evStore   *evidence.Store
	scopeHash codec.Hash
	sessionID string
	blockCh   <-chan struct{}
	onFrame   func()
}

func (p *diskBackedCrashTestPersistence) WriteEvidence(ctx context.Context, r EvidenceRecord) error {
	if strings.HasPrefix(r.Kind, OutputStreamFramePrefix) {
		if p.onFrame != nil {
			p.onFrame()
		}
		if p.blockCh != nil {
			select {
			case <-p.blockCh:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
	_, err := p.evStore.Write(ctx, evidence.WriteRequest{
		TaskHash:  p.scopeHash,
		SessionID: p.sessionID,
		TaskID:    r.TaskID,
		Kind:      r.Kind,
		Data:      r.Data,
	})
	return err
}

func (p *diskBackedCrashTestPersistence) WriteEvidenceBatch(ctx context.Context, records []EvidenceRecord) error {
	for _, r := range records {
		if strings.HasPrefix(r.Kind, OutputStreamFramePrefix) {
			if p.onFrame != nil {
				p.onFrame()
			}
			if p.blockCh != nil {
				select {
				case <-p.blockCh:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			break
		}
	}
	reqs := make([]evidence.WriteRequest, len(records))
	for i, r := range records {
		reqs[i] = evidence.WriteRequest{
			TaskHash:  p.scopeHash,
			SessionID: p.sessionID,
			TaskID:    r.TaskID,
			Kind:      r.Kind,
			Data:      r.Data,
		}
	}
	_, err := p.evStore.WriteBatch(ctx, reqs)
	return err
}

func (p *diskBackedCrashTestPersistence) ReadArtifact(ctx context.Context, taskID, kind string) ([]byte, error) {
	data, err := p.evStore.ReadTaskKind(ctx, p.scopeHash, kind)
	if errors.Is(err, evidence.ErrArtifactNotFound) {
		return p.recordingPersistence.ReadArtifact(ctx, taskID, kind)
	}
	return data, err
}

func (p *diskBackedCrashTestPersistence) OutputStreamFrames(ctx context.Context, _ string) ([]builderclient.OutputChunk, error) {
	artifacts, err := p.evStore.TaskArtifacts(ctx, p.scopeHash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var frames []builderclient.OutputChunk
	for _, a := range artifacts {
		kind := string(a.Kind)
		if !strings.HasPrefix(kind, OutputStreamFramePrefix) {
			continue
		}
		raw, rErr := p.evStore.ReadTaskKind(ctx, p.scopeHash, kind)
		if rErr != nil {
			return nil, rErr
		}
		var chunk builderclient.OutputChunk
		if uErr := json.Unmarshal(raw, &chunk); uErr != nil {
			return nil, uErr
		}
		frames = append(frames, chunk)
	}
	sort.Slice(frames, func(i, j int) bool { return frames[i].Seq < frames[j].Seq })
	return frames, nil
}

// TestCrashAfterFirstFrameSentBeforeAsyncFlushRefusesRegeneration verifies:
//  1. The attempt's started marker (OutputStreamStartedKind(0)) is durable
//     before frame 0 is signed.
//  2. Frame 0 is signed and sent to Nexus (SendChunk) while the first
//     asynchronous disk batch flush has NOT yet completed, and the Worker
//     process crashes/restarts (0 frames durable on disk!). Having signed, the
//     attempt records no clean abort.
//  3. After reopening PebbleDB and evidence.Store from disk, re-entering
//     newOutputRecorder / HandleAssignmentFinalized strictly refuses to
//     regenerate or sign a second prefix with RegenerationForbidden
//     (FaultCodeOutputFramesAlreadySigned).
func TestCrashAfterFirstFrameSentBeforeAsyncFlushRefusesRegeneration(t *testing.T) {
	const servedModel = "test/crash-before-first-flush"
	modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
	var engineCalls atomic.Int32
	holdSecondToken := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
			return
		}
		if request.URL.Path != "/v1/completions" {
			http.NotFound(w, request)
			return
		}
		engineCalls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		firstPayload, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
			"text": "first-frame-prefix-A", "finish_reason": nil, "prompt_token_ids": []int{42}, "token_ids": []int{7},
			"logprobs": map[string]any{"token_logprobs": []float64{-0.25}, "top_logprobs": []modelservice.TopLogprobRow{engineTopLogprobs(7, -0.25)}},
		}}})
		_, _ = fmt.Fprintf(w, "data: %s\n\n", firstPayload)
		w.(http.Flusher).Flush()
		select {
		case <-holdSecondToken:
		case <-request.Context().Done():
			return
		}
	}))
	defer server.Close()
	defer close(holdSecondToken)

	h, _, _ := generationBoundHarness(t, 8, modelID)
	enableEvidenceSchema(&h)
	event := finalizedTask()
	event.ModelID = modelID
	h.snapshotReader.seedFrom(event)
	service := modelservice.NewLocalService(server.URL, "crash-guard", 1, 5*time.Second, time.Second)
	if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
		t.Fatal(err)
	}
	service.SetStreamInference(true)
	h.worker.cfg.Model, h.worker.cfg.ModelServiceID = service, "crash-guard"

	kvDir := filepath.Join(t.TempDir(), "cortex.kv")
	evDir := filepath.Join(t.TempDir(), "evidence")
	db1, err := store.Open(context.Background(), kvDir)
	if err != nil {
		t.Fatal(err)
	}
	evStore1, err := evidence.NewStore(evDir, db1)
	if err != nil {
		_ = db1.Close()
		t.Fatal(err)
	}
	facts := workerTestServedTaskFacts(event.TaskID)
	scopeHash := codec.Hash(layout.DispatchEvidenceScope(
		layout.StoredHash(codec.Hash(facts.AcceptedTaskHash)),
		layout.StoredHash(h.worker.cfg.DispatchTicketHash),
	))

	blockAsyncFlush := make(chan struct{})
	asyncFlushEntered := make(chan struct{})
	var flushOnce sync.Once
	diskPersist1 := &diskBackedCrashTestPersistence{
		recordingPersistence: h.persistence,
		evStore:              evStore1,
		scopeHash:            scopeHash,
		sessionID:            event.SessionID,
		blockCh:              blockAsyncFlush,
		onFrame:              func() { flushOnce.Do(func() { close(asyncFlushEntered) }) },
	}
	h.worker.cfg.Persistence = diskPersist1

	data := &observedTaskData{recordingTaskData: h.taskData}
	h.worker.cfg.TaskData = data
	frame0Sent := make(chan builderclient.OutputChunk, 1)
	var sentOnce sync.Once
	data.onSend = func(chunk builderclient.OutputChunk) error {
		sentOnce.Do(func() { frame0Sent <- cloneOutputChunk(chunk) })
		return nil
	}

	attempt1Ctx, cancelAttempt1 := context.WithCancel(context.Background())
	attempt1Done := make(chan error, 1)
	go func() {
		_, runErr := h.worker.HandleAssignmentFinalized(attempt1Ctx, event)
		attempt1Done <- runErr
	}()

	var signedFrame0 builderclient.OutputChunk
	select {
	case signedFrame0 = <-frame0Sent:
	case <-time.After(5 * time.Second):
		t.Fatal("frame 0 was not streamed before crash")
	}
	select {
	case <-asyncFlushEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("background persistence loop never picked up frame 0")
	}

	// Simulate abrupt process death right after frame 0 left on the wire while
	// the first async disk batch is still unpersisted.
	cancelAttempt1()
	<-attempt1Done
	if err := db1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen PebbleDB + evidence.Store from disk in a fresh "restarted process".
	db2, err := store.Open(context.Background(), kvDir)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	evStore2, err := evidence.NewStore(evDir, db2)
	if err != nil {
		t.Fatal(err)
	}
	diskPersist2 := &diskBackedCrashTestPersistence{
		recordingPersistence: &recordingPersistence{},
		evStore:              evStore2,
		scopeHash:            scopeHash,
		sessionID:            event.SessionID,
	}

	// Confirm 0 frames made it to disk before the crash, yet the attempt's
	// started marker IS durable on disk.
	persistedFrames, err := diskPersist2.OutputStreamFrames(context.Background(), event.TaskID)
	if err != nil || len(persistedFrames) != 0 {
		t.Fatalf("persistedFrames after pre-flush crash = %d (err=%v), want 0", len(persistedFrames), err)
	}
	if _, err := diskPersist2.ReadArtifact(context.Background(), event.TaskID, OutputStreamStartedKind(0)); err != nil {
		t.Fatalf("OutputStreamStartedKind(0) missing on disk after crash: %v", err)
	}
	// Frame 0 was signed and sent, so the attempt must not have recorded a clean abort.
	if _, err := diskPersist2.ReadArtifact(context.Background(), event.TaskID, OutputStreamAbortedKind(0)); !errors.Is(err, ErrCheckpointNotFound) {
		t.Fatalf("OutputStreamAbortedKind(0) after a signed frame: err=%v, want not found", err)
	}

	restartedCfg := h.worker.cfg
	restartedCfg.Persistence = diskPersist2
	restarted := New(restartedCfg)

	// Direct newOutputRecorder entry must refuse immediately with RegenerationForbidden.
	if _, recErr := restarted.newOutputRecorder(context.Background(), event); modelservice.ClassOf(recErr) != modelservice.FaultRegenerationForbidden ||
		modelservice.FaultCode(recErr) != modelservice.FaultCodeOutputFramesAlreadySigned {
		t.Fatalf("restarted newOutputRecorder err = %v (code=%q), want RegenerationForbidden(%s)",
			recErr, modelservice.FaultCode(recErr), modelservice.FaultCodeOutputFramesAlreadySigned)
	}

	// Full HandleAssignmentFinalized entry must likewise refuse without calling the engine or signing any frame.
	var secondRunSent atomic.Int32
	data.onSend = func(builderclient.OutputChunk) error {
		secondRunSent.Add(1)
		return nil
	}
	if _, runErr := restarted.HandleAssignmentFinalized(context.Background(), event); modelservice.ClassOf(runErr) != modelservice.FaultRegenerationForbidden ||
		modelservice.FaultCode(runErr) != modelservice.FaultCodeOutputFramesAlreadySigned {
		t.Fatalf("restarted HandleAssignmentFinalized err = %v, want RegenerationForbidden(%s)",
			runErr, modelservice.FaultCodeOutputFramesAlreadySigned)
	}
	if engineCalls.Load() != 1 || secondRunSent.Load() != 0 || len(signedFrame0.WorkerSignature) == 0 {
		t.Fatalf("engineCalls=%d secondRunSent=%d: restarted Worker must never re-invoke engine or sign a conflicting prefix",
			engineCalls.Load(), secondRunSent.Load())
	}
}

// TestPersistLoopErrorImmediatelyHaltsOutboundFrameStreaming verifies Audit
// Finding #4: once persistLoop records a disk persistence error (e.g. ENOSPC),
// emit must stop sending subsequent frames immediately rather than streaming
// the full response for free and only failing at finish().
func TestPersistLoopErrorImmediatelyHaltsOutboundFrameStreaming(t *testing.T) {
	const servedModel = "test/persist-err-halts-stream"
	modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
	// 6 chunks, each large enough to exceed the ramped minFrameBytes up to 256 B.
	chunks := make([]string, 6)
	for i := range chunks {
		chunks[i] = fmt.Sprintf("chunk-%d-%s", i, strings.Repeat("x", 260))
	}
	persistFailed := make(chan struct{})
	var persistFailOnce sync.Once

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
			return
		}
		if request.URL.Path != "/v1/completions" {
			http.NotFound(w, request)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for idx, part := range chunks {
			var finish any
			if idx == len(chunks)-1 {
				finish = "stop"
			}
			payload, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
				"text": part, "finish_reason": finish, "prompt_token_ids": []int{42}, "token_ids": []int{idx + 10},
				"logprobs": map[string]any{"token_logprobs": []float64{-0.25}, "top_logprobs": []modelservice.TopLogprobRow{engineTopLogprobs(idx+10, -0.25)}},
			}}})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
			w.(http.Flusher).Flush()
			if idx == 0 {
				// Wait until persistLoop has processed frame 0's ENOSPC error
				// before streaming frames 1..5 from the engine.
				<-persistFailed
			}
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	h, _, _ := generationBoundHarness(t, 16, modelID)
	enableEvidenceSchema(&h)
	event := finalizedTask()
	event.ModelID = modelID
	h.snapshotReader.seedFrom(event)
	service := modelservice.NewLocalService(server.URL, "persist-halt", 1, 5*time.Second, time.Second)
	if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
		t.Fatal(err)
	}
	service.SetStreamInference(true)
	h.worker.cfg.Model, h.worker.cfg.ModelServiceID = service, "persist-halt"

	frame0Sent := make(chan struct{})
	var frame0SentOnce sync.Once
	errDiskFull := errors.New("write frame: no space left on device")
	h.persistence.evidenceWriteError = func(record EvidenceRecord) error {
		if strings.HasPrefix(record.Kind, OutputStreamFramePrefix) {
			<-frame0Sent
			defer persistFailOnce.Do(func() {
				// Give persistLoop a brief scheduling turn to assign r.persistErr
				// right after WriteEvidence returns.
				time.AfterFunc(2*time.Millisecond, func() { close(persistFailed) })
			})
			return errDiskFull
		}
		return nil
	}

	data := &observedTaskData{recordingTaskData: h.taskData}
	h.worker.cfg.TaskData = data
	var sentFrames atomic.Int32
	var finCalled atomic.Bool
	data.onSend = func(builderclient.OutputChunk) error {
		sentFrames.Add(1)
		frame0SentOnce.Do(func() { close(frame0Sent) })
		return nil
	}
	data.onFinish = func() error {
		finCalled.Store(true)
		return nil
	}

	_, err := h.worker.HandleAssignmentFinalized(context.Background(), event)
	if err == nil || !strings.Contains(err.Error(), "no space left on device") {
		t.Fatalf("HandleAssignmentFinalized err = %v, want disk full error", err)
	}
	// Only frame 0 was sent before persistLoop hit ENOSPC; frames 1..5 MUST NOT
	// be streamed out once persistErr is set.
	if got := sentFrames.Load(); got != 1 {
		t.Fatalf("sentFrames = %d, want 1 (must stop streaming subsequent frames immediately after persistErr)", got)
	}
	if finCalled.Load() || len(h.taskData.relays) != 0 {
		t.Fatalf("finCalled=%v relays=%d, want neither Fin nor InferReceipt on persistence failure",
			finCalled.Load(), len(h.taskData.relays))
	}
}

// TestAsyncFramePersistenceToggleFalseRestoresSynchronousPreSendJournal
// verifies Audit Requirement #6: setting AsyncFramePersistence to false reverts
// completely to the baseline synchronous path where every frame is durable in
// Persistence BEFORE SendChunk sends it over the wire.
func TestAsyncFramePersistenceToggleFalseRestoresSynchronousPreSendJournal(t *testing.T) {
	const servedModel = "test/sync-fallback-toggle"
	modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
			return
		}
		if request.URL.Path != "/v1/completions" {
			http.NotFound(w, request)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for idx, part := range []string{"sync-frame-zero!", "sync-frame-one-that-is-32-bytes!"} {
			var finish any
			if idx == 1 {
				finish = "stop"
			}
			payload, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{
				"text": part, "finish_reason": finish, "prompt_token_ids": []int{42}, "token_ids": []int{idx + 7},
				"logprobs": map[string]any{"token_logprobs": []float64{-0.25}, "top_logprobs": []modelservice.TopLogprobRow{engineTopLogprobs(idx+7, -0.25)}},
			}}})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
			w.(http.Flusher).Flush()
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()

	h, _, _ := generationBoundHarness(t, 8, modelID)
	enableEvidenceSchema(&h)
	syncOnly := false
	h.worker.cfg.AsyncFramePersistence = &syncOnly

	event := finalizedTask()
	event.ModelID = modelID
	h.snapshotReader.seedFrom(event)
	service := modelservice.NewLocalService(server.URL, "sync-toggle", 1, 5*time.Second, time.Second)
	if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
		t.Fatal(err)
	}
	service.SetStreamInference(true)
	h.worker.cfg.Model, h.worker.cfg.ModelServiceID = service, "sync-toggle"

	data := &observedTaskData{recordingTaskData: h.taskData}
	h.worker.cfg.TaskData = data
	var checkedFrames int
	data.onSend = func(chunk builderclient.OutputChunk) error {
		stored, rErr := h.persistence.ReadArtifact(context.Background(), event.TaskID, OutputStreamFrameKind(chunk.Seq))
		if rErr != nil {
			return fmt.Errorf("frame %d sent before synchronous persistence completed: %w", chunk.Seq, rErr)
		}
		var durable builderclient.OutputChunk
		if uErr := json.Unmarshal(stored, &durable); uErr != nil {
			return uErr
		}
		if !reflect.DeepEqual(durable, chunk) {
			return errors.New("sent frame differs from pre-send durable bytes")
		}
		checkedFrames++
		return nil
	}

	if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err != nil {
		t.Fatalf("HandleAssignmentFinalized(AsyncFramePersistence=false) = %v", err)
	}
	if checkedFrames != 2 || len(h.taskData.relays) != 1 {
		t.Fatalf("checkedFrames=%d relays=%d, want 2 synchronously journaled frames and 1 relayed receipt",
			checkedFrames, len(h.taskData.relays))
	}
}
