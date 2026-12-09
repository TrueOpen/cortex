package worker

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/taskfacts"
)

type concurrentStreamTaskData struct {
	*recordingTaskData
	mu      sync.Mutex
	chunks  map[string][]builderclient.OutputChunk
	fins    map[string][]builderclient.OutputFin
	streams map[string]int
}

func (c *concurrentStreamTaskData) OpenTaskOutputStream(ctx context.Context, endpoint string, request builderclient.OutputStreamRequest) (builderclient.TaskOutputStream, error) {
	stream, err := c.recordingTaskData.OpenTaskOutputStream(ctx, endpoint, request)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if c.chunks == nil {
		c.chunks = make(map[string][]builderclient.OutputChunk)
		c.fins = make(map[string][]builderclient.OutputFin)
		c.streams = make(map[string]int)
	}
	c.streams[request.TaskID]++
	for _, replay := range request.ReplayChunks {
		c.chunks[request.TaskID] = append(c.chunks[request.TaskID], builderclient.OutputChunk{
			Seq:                       replay.Seq,
			Text:                      append([]byte(nil), replay.Text...),
			MMRRoot:                   replay.MMRRoot,
			WorkerSignature:           append([]byte(nil), replay.WorkerSignature...),
			CumulativeGeneratedTokens: replay.CumulativeGeneratedTokens,
		})
	}
	c.mu.Unlock()
	return &concurrentRecordedOutputStream{
		TaskOutputStream: stream,
		owner:            c,
		taskID:           request.TaskID,
	}, nil
}

type concurrentRecordedOutputStream struct {
	builderclient.TaskOutputStream
	owner  *concurrentStreamTaskData
	taskID string
}

func (s *concurrentRecordedOutputStream) SendChunk(chunk builderclient.OutputChunk) error {
	if err := s.TaskOutputStream.SendChunk(chunk); err != nil {
		return err
	}
	s.owner.mu.Lock()
	s.owner.chunks[s.taskID] = append(s.owner.chunks[s.taskID], builderclient.OutputChunk{
		Seq:                       chunk.Seq,
		Text:                      append([]byte(nil), chunk.Text...),
		MMRRoot:                   chunk.MMRRoot,
		WorkerSignature:           append([]byte(nil), chunk.WorkerSignature...),
		CumulativeGeneratedTokens: chunk.CumulativeGeneratedTokens,
	})
	s.owner.mu.Unlock()
	return nil
}

func (s *concurrentRecordedOutputStream) Finish(fin builderclient.OutputFin) (builderclient.OutputStreamResult, error) {
	result, err := s.TaskOutputStream.Finish(fin)
	if err != nil {
		return result, err
	}
	s.owner.mu.Lock()
	s.owner.fins[s.taskID] = append(s.owner.fins[s.taskID], builderclient.OutputFin{
		FinishReason:    fin.FinishReason,
		WorkerSignature: append([]byte(nil), fin.WorkerSignature...),
	})
	s.owner.mu.Unlock()
	return result, nil
}

type statelessConcurrentFactsReader struct {
	generationDigest codec.Hash
}

func (r statelessConcurrentFactsReader) acceptedHash(taskID string) codec.Hash {
	return codec.HashWithDomain("CONCURRENT_WORKER_ACCEPTED_TASK_V1", []byte(taskID))
}

func (r statelessConcurrentFactsReader) TaskFacts(_ context.Context, taskID string) (taskfacts.Facts, error) {
	accepted := r.acceptedHash(taskID)
	return taskfacts.Facts{
		TaskID: taskID,
		TaskReceiptFactsSnapshot: chainclient.TaskReceiptFactsSnapshot{
			AcceptedTaskHash:       chainclient.ProtoBytes32(accepted[:]),
			GenerationParamsDigest: chainclient.ProtoBytes32(r.generationDigest[:]),
		},
	}, nil
}

func TestWorkerConcurrentAssignmentsRaceFree(t *testing.T) {
	const (
		numTasks    = 16
		servedModel = "test/concurrent-live-stream"
	)
	modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/v1/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
			return
		}
		if req.URL.Path != "/v1/completions" {
			http.NotFound(w, req)
			return
		}
		var body struct {
			Prompt string `json:"prompt"`
		}
		if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		flusher := w.(http.Flusher)
		frames := []struct {
			text  string
			token int
			final bool
		}{
			{text: fmt.Sprintf("[%s:frame-0]", body.Prompt), token: 101, final: false},
			{text: fmt.Sprintf("[%s:frame-1-mid]", body.Prompt), token: 102, final: false},
			{text: fmt.Sprintf("[%s:frame-2-end]", body.Prompt), token: 103, final: true},
		}
		for _, frame := range frames {
			var finish any
			if frame.final {
				finish = "stop"
			}
			payload, _ := json.Marshal(map[string]any{
				"choices": []any{map[string]any{
					"text":             frame.text,
					"finish_reason":    finish,
					"prompt_token_ids": []int{42},
					"token_ids":        []int{frame.token},
					"logprobs": map[string]any{
						"token_logprobs": []float64{-0.25},
						"top_logprobs":   []modelservice.TopLogprobRow{engineTopLogprobs(frame.token, -0.25)},
					},
				}},
			})
			_, _ = fmt.Fprintf(w, "data: %s\n\n", payload)
			flusher.Flush()
			// Small yield between streamed tokens so all 16 concurrent tasks overlap
			// across openStreamConcurrently, ObserveInferFrame, stream handover, and Fin.
			time.Sleep(time.Millisecond)
		}
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	}))
	defer server.Close()

	h := newHarness(t)
	enableEvidenceSchema(&h)
	h.worker.cfg.FakeOutput = false
	// Small frame floor so every SSE token chunk triggers its own signed OutputChunk
	// frame across the ramp (3 frames + Fin per task).
	h.worker.cfg.StreamLimits.MinOutputStreamFrameBytes = 8

	generation := nodewire.GenerationContext{
		ModelID:            modelID,
		ProfileVersion:     1,
		TaskType:           2,
		OutputBudgetBucket: 1,
		Params: nodewire.GenerationParamsV1{
			SchemaVersion:     1,
			MaxOutputTokens:   16,
			MaxOutputDuration: 5000,
			DecodingParams: nodewire.DecodingParamsV1{
				SamplingEnabled:      true,
				TemperatureMilli:     700,
				TopPPPM:              950000,
				Seed:                 7,
				RepetitionPenaltyPPM: 1050000,
			},
		},
	}
	genDigest, err := generation.Digest()
	if err != nil {
		t.Fatal(err)
	}
	factsReader := statelessConcurrentFactsReader{generationDigest: genDigest}
	h.worker.cfg.TaskFacts = factsReader
	h.worker.cfg.GenerationReader = generationReaderFunc(func(_ context.Context, taskID string, accepted codec.Hash) (nodewire.GenerationContext, error) {
		if accepted != factsReader.acceptedHash(taskID) {
			return nodewire.GenerationContext{}, fmt.Errorf("unexpected accepted hash for %s", taskID)
		}
		return generation.Clone(), nil
	})

	service := modelservice.NewLocalService(server.URL, "concurrent-live-stream", numTasks, 15*time.Second, time.Second)
	if err := service.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
		t.Fatal(err)
	}
	service.SetStreamInference(true)
	h.worker.cfg.Model = service
	h.worker.cfg.ModelServiceID = "concurrent-live-stream"

	streamTracker := &concurrentStreamTaskData{recordingTaskData: h.taskData}
	h.worker.cfg.TaskData = streamTracker

	collectedTrace := &traceLines{}
	h.worker.cfg.Trace = collectedTrace.trace()

	sharedWorker := h.worker
	sessionID := "94097828fc31a8c8d29210df48901a85de7fd013f686b17be77d1be29cb7a98b"
	events := make([]chainclient.AssignmentFinalized, numTasks)
	wantOutputs := make([]string, numTasks)
	for i := range numTasks {
		seq := uint64(100 + i)
		prompt := fmt.Sprintf("task-prompt-%02d", i)
		ev := finalizedTask()
		ev.SessionID = sessionID
		ev.OrderSequence = seq
		ev.TaskID = canonicalTaskID(sessionID, seq)
		ev.OrderDigest = codec.HashWithDomain("TEST_CONCURRENT_ORDER", []byte(ev.TaskID))
		ev.ModelID = modelID
		ev.Input = []byte(prompt)
		h.snapshotReader.seedFrom(ev)
		events[i] = ev
		wantOutputs[i] = fmt.Sprintf("[%s:frame-0][%s:frame-1-mid][%s:frame-2-end]", prompt, prompt, prompt)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var stopReader atomic.Bool
	var readerWG sync.WaitGroup
	readerWG.Go(func() {
		for !stopReader.Load() {
			for i := range numTasks {
				_, _ = sharedWorker.Result(events[i].TaskID)
			}
			time.Sleep(250 * time.Microsecond)
		}
	})

	results := make([]InferResult, numTasks)
	errs := make([]error, numTasks)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	for i := range numTasks {
		wg.Go(func() {
			<-startGate
			results[i], errs[i] = sharedWorker.HandleAssignmentFinalized(ctx, events[i])
		})
	}
	close(startGate)
	wg.Wait()
	stopReader.Store(true)
	readerWG.Wait()

	for i := range numTasks {
		if errs[i] != nil {
			t.Fatalf("task %d (%s) failed: %v", i, events[i].TaskID, errs[i])
		}
		taskID := events[i].TaskID
		gotResult, ok := sharedWorker.Result(taskID)
		if !ok {
			t.Fatalf("sharedWorker.Result(%s) missing after completion", taskID)
		}
		if gotResult.Receipt.OutputHash != results[i].Receipt.OutputHash || gotResult.TaskDataReceipt.ServiceSignature == "" {
			t.Fatalf("task %d retained result mismatch: got=%+v want=%+v", i, gotResult, results[i])
		}

		streamTracker.mu.Lock()
		chunks := append([]builderclient.OutputChunk(nil), streamTracker.chunks[taskID]...)
		fins := append([]builderclient.OutputFin(nil), streamTracker.fins[taskID]...)
		streamTracker.mu.Unlock()

		if len(chunks) < 2 {
			t.Fatalf("task %d (%s) streamed %d chunks, want >= 2 live frames", i, taskID, len(chunks))
		}
		if len(fins) != 1 {
			t.Fatalf("task %d (%s) delivered %d Fins, want 1", i, taskID, len(fins))
		}
		accepted := factsReader.acceptedHash(taskID)
		var assembled bytes.Buffer
		for idx, chunk := range chunks {
			if chunk.Seq != uint64(idx) {
				t.Fatalf("task %d chunk %d has seq=%d, want %d", i, idx, chunk.Seq, idx)
			}
			assembled.Write(chunk.Text)
			digest, err := nodewire.OutputChunkSigningDigest(sharedWorker.cfg.ChainID, accepted[:], sharedWorker.cfg.DispatchTicketHash[:], chunk.Seq, chunk.MMRRoot[:])
			if err != nil {
				t.Fatal(err)
			}
			if err := signer.VerifyDigestSignature(sharedWorker.cfg.SignerPubkey, digest, chunk.WorkerSignature); err != nil {
				t.Fatalf("task %d chunk %d signature invalid: %v", i, idx, err)
			}
		}
		if assembled.String() != wantOutputs[i] {
			t.Fatalf("task %d streamed %q, want %q", i, assembled.String(), wantOutputs[i])
		}
		last := chunks[len(chunks)-1]
		finDigest, err := nodewire.OutputFinSigningDigest(sharedWorker.cfg.ChainID, accepted[:], sharedWorker.cfg.DispatchTicketHash[:], last.Seq, last.MMRRoot[:], fins[0].FinishReason)
		if err != nil {
			t.Fatal(err)
		}
		if err := signer.VerifyDigestSignature(sharedWorker.cfg.SignerPubkey, finDigest, fins[0].WorkerSignature); err != nil {
			t.Fatalf("task %d Fin signature invalid: %v", i, err)
		}
		if _, err := h.persistence.ReadArtifact(ctx, taskID, "worker-output-stream-stored"); err != nil {
			t.Fatalf("task %d stored stream marker missing: %v", i, err)
		}
	}

	// Confirm every one of the 16 tasks emitted its own infer_prepare_completed
	// with task_facts_calls=1 (no cross-task preparation trace clobbering).
	prepareLines := 0
	for _, line := range collectedTrace.snapshot() {
		if strings.HasPrefix(line, "task trace event=infer_prepare_completed ") {
			prepareLines++
			if !strings.Contains(line, "task_facts_calls=1") {
				t.Fatalf("infer_prepare_completed corrupted across concurrent tasks: %s", line)
			}
		}
	}
	if prepareLines != numTasks {
		t.Fatalf("infer_prepare_completed count = %d, want %d", prepareLines, numTasks)
	}

	// Verify w.results / w.Result(taskID) is strictly bounded to maxRetainedWorkerResults
	// and race-free under concurrent inserts and reads beyond capacity.
	const overflowEntries = maxRetainedWorkerResults + 200
	var boundWG sync.WaitGroup
	for g := range 8 {
		boundWG.Go(func() {
			for j := g; j < overflowEntries; j += 8 {
				id := fmt.Sprintf("overflow-task-%04d", j)
				sharedWorker.results.set(id, InferResult{Started: true, OutputRef: id})
				_, _ = sharedWorker.Result(id)
			}
		})
	}
	boundWG.Wait()
	if got := sharedWorker.results.len(); got != maxRetainedWorkerResults {
		t.Fatalf("retained worker results len = %d, want bounded cap %d", got, maxRetainedWorkerResults)
	}
	// Sequential sweep confirms FIFO ring eviction drops oldest entries cleanly.
	for j := range overflowEntries {
		id := fmt.Sprintf("fifo-task-%04d", j)
		sharedWorker.results.set(id, InferResult{Started: true, OutputRef: id})
	}
	if got := sharedWorker.results.len(); got != maxRetainedWorkerResults {
		t.Fatalf("retained worker results len after FIFO sweep = %d, want %d", got, maxRetainedWorkerResults)
	}
	if _, ok := sharedWorker.Result("fifo-task-0000"); ok {
		t.Fatal("oldest entry fifo-task-0000 was not evicted past maxRetainedWorkerResults")
	}
	newestID := fmt.Sprintf("fifo-task-%04d", overflowEntries-1)
	if res, ok := sharedWorker.Result(newestID); !ok || res.OutputRef != newestID {
		t.Fatalf("newest entry %s missing from bounded cache: ok=%v res=%+v", newestID, ok, res)
	}
}

type perTaskDiffusionGenerator struct {
	deliveries map[string]DiffusionDelivery
}

func (g perTaskDiffusionGenerator) GenerateDiffusion(_ context.Context, task DiffusionTask) (DiffusionDelivery, error) {
	d, ok := g.deliveries[task.TaskID]
	if !ok {
		return DiffusionDelivery{}, fmt.Errorf("missing delivery for %s", task.TaskID)
	}
	return d, nil
}

type perTaskDiffusionFacts struct {
	generations map[string]nodewire.GenerationContext
}

func (f perTaskDiffusionFacts) acceptedHash(taskID string) codec.Hash {
	return codec.HashWithDomain("CONCURRENT_DIFFUSION_ACCEPTED_TASK_V1", []byte(taskID))
}

func (f perTaskDiffusionFacts) TaskFacts(_ context.Context, taskID string) (taskfacts.Facts, error) {
	gen, ok := f.generations[taskID]
	if !ok {
		return taskfacts.Facts{}, fmt.Errorf("missing generation for %s", taskID)
	}
	digest, err := gen.Digest()
	if err != nil {
		return taskfacts.Facts{}, err
	}
	accepted := f.acceptedHash(taskID)
	return taskfacts.Facts{
		TaskID: taskID,
		TaskReceiptFactsSnapshot: chainclient.TaskReceiptFactsSnapshot{
			AcceptedTaskHash:       chainclient.ProtoBytes32(accepted[:]),
			GenerationParamsDigest: chainclient.ProtoBytes32(digest[:]),
		},
	}, nil
}

func TestWorkerConcurrentDiffusionAndSpeechRaceFree(t *testing.T) {
	const numTasks = 12
	h := newDiffusionHarness(t)
	sessionID := "94097828fc31a8c8d29210df48901a85de7fd013f686b17be77d1be29cb7a98b"

	generations := make(map[string]nodewire.GenerationContext, numTasks)
	deliveries := make(map[string]DiffusionDelivery, numTasks)
	events := make([]chainclient.AssignmentFinalized, numTasks)
	wantMedia := make([]string, numTasks)

	for i := range numTasks {
		seq := uint64(300 + i)
		ev := finalizedTask()
		ev.SessionID = sessionID
		ev.OrderSequence = seq
		ev.TaskID = canonicalTaskID(sessionID, seq)
		ev.OrderDigest = codec.HashWithDomain("TEST_CONCURRENT_DIFFUSION_ORDER", []byte(ev.TaskID))
		ev.Input = []byte(fmt.Sprintf(`{"prompt":"multimodal-order-%02d"}`, i))

		gen := diffusionTestGeneration()
		var file []byte
		var mediaType string
		switch i % 3 {
		case 0:
			gen.TaskType = 5
			gen.Params.MaxOutputTokens = uint64(400 + i)
			mediaType = "image/png"
			file = []byte(fmt.Sprintf("\x89PNG\r\n\x1a\nimage-payload-%02d", i))
		case 1:
			gen.TaskType = 7
			gen.Params.MaxOutputTokens = uint64(900 + i)
			mediaType = "video/mp4"
			file = []byte(fmt.Sprintf("\x00\x00\x00\x18ftypmp42video-payload-%02d", i))
		default:
			gen.TaskType = 8
			gen.Params.MaxOutputTokens = uint64(80 + i)
			mediaType = "audio/wav"
			file = append([]byte("RIFF\x2a\x00\x00\x00WAVEfmt "), []byte(fmt.Sprintf("speech-payload-%02d-padded-wav", i))...)
		}
		generations[ev.TaskID] = gen
		deliveries[ev.TaskID] = DiffusionDelivery{
			File:             file,
			MediaType:        mediaType,
			AnchorRoot:       sha256.Sum256([]byte(fmt.Sprintf("anchor-root-%02d", i))),
			FilePath:         [][32]byte{sha256.Sum256([]byte("sib-a")), sha256.Sum256([]byte("sib-b"))},
			OpeningHash:      sha256.Sum256([]byte(fmt.Sprintf("opening-%02d", i))),
			OpeningSizeBytes: uint64(2048 + i),
		}
		events[i] = ev
		wantMedia[i] = mediaType
	}

	factsReader := perTaskDiffusionFacts{generations: generations}
	h.worker.cfg.TaskFacts = factsReader
	h.worker.cfg.GenerationReader = generationReaderFunc(func(_ context.Context, taskID string, accepted codec.Hash) (nodewire.GenerationContext, error) {
		if accepted != factsReader.acceptedHash(taskID) {
			return nodewire.GenerationContext{}, fmt.Errorf("accepted hash mismatch for %s", taskID)
		}
		gen, ok := generations[taskID]
		if !ok {
			return nodewire.GenerationContext{}, fmt.Errorf("missing generation for %s", taskID)
		}
		return gen.Clone(), nil
	})
	generator := perTaskDiffusionGenerator{deliveries: deliveries}

	sharedWorker := h.worker
	results := make([]InferResult, numTasks)
	errs := make([]error, numTasks)
	startGate := make(chan struct{})
	var wg sync.WaitGroup
	for i := range numTasks {
		wg.Go(func() {
			<-startGate
			results[i], errs[i] = sharedWorker.HandleDiffusionAssignment(context.Background(), events[i], generator)
		})
	}
	close(startGate)
	wg.Wait()

	for i := range numTasks {
		if errs[i] != nil {
			t.Fatalf("multimodal task %d (%s, media %s) failed: %v", i, events[i].TaskID, wantMedia[i], errs[i])
		}
		taskID := events[i].TaskID
		retained, ok := sharedWorker.Result(taskID)
		if !ok {
			t.Fatalf("sharedWorker.Result(%s) missing after HandleDiffusionAssignment", taskID)
		}
		sum := sha256.Sum256(deliveries[taskID].File)
		if results[i].TaskDataReceipt.OutputHash != hex.EncodeToString(sum[:]) || retained.Receipt.OutputHash != codec.Hash(sum) {
			t.Fatalf("task %d output hash mismatch: receipt=%s retained=%s", i, results[i].TaskDataReceipt.OutputHash, retained.Receipt.OutputHash)
		}
		if results[i].TaskDataReceipt.GeneratedTokenCount != generations[taskID].Params.MaxOutputTokens {
			t.Fatalf("task %d work units = %d, want %d", i, results[i].TaskDataReceipt.GeneratedTokenCount, generations[taskID].Params.MaxOutputTokens)
		}
	}
	taskDataFakeMu.Lock()
	totalUploads := len(h.taskData.uploads)
	taskDataFakeMu.Unlock()
	if totalUploads != numTasks*3 {
		t.Fatalf("total Task Builder uploads = %d, want %d", totalUploads, numTasks*3)
	}
}
