package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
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
	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
)

// optionalEvidenceStoreBatcher allows this single benchmark driver file to
// compile identically on both baseline 7e74503 (before Store.WriteBatch existed)
// and on feat/v1-D4-stream-hotpath HEAD (where Store.WriteBatch is used).
type optionalEvidenceStoreBatcher interface {
	WriteBatch(context.Context, []evidence.WriteRequest) ([]evidence.Ref, error)
}

type d4BenchProfileResolver struct {
	snapshot chainclient.CurrentProfileSnapshot
}

func (r d4BenchProfileResolver) ResolveLocalProfile(context.Context, string, string) (chainclient.CurrentProfileSnapshot, error) {
	return r.snapshot, nil
}

type d4BenchOutputDecodingSource struct{}

func (d4BenchOutputDecodingSource) OutputDecoding(context.Context, chainclient.CurrentProfileSnapshot) (modelmanifest.OutputDecoding, error) {
	return modelmanifest.OutputDecoding{
		Decoder:             "HF_TOKENIZERS_V1",
		EOSTokenIDs:         []uint32{2},
		RenderSpecialTokens: true,
		StripTrailingEOS:    true,
	}, nil
}

func d4BenchProfileSnapshot(modelID string, topK uint32) chainclient.CurrentProfileSnapshot {
	snap := chainclient.CurrentProfileSnapshot{
		ModelID:        modelID,
		ProfileVersion: chainclient.NewProfileVersion(1),
		ManifestHash:   []byte(strings.Repeat("\xab", 32)),
		RuntimeClass:   "CAUSAL_LM_PREFILL_LOGPROBS_V1",
		RequiredTopK:   topK,
	}
	snap.VerificationProfile.IncludeGeneratedSpecialTokens = true
	m := &snap.VerificationProfile.Metrics
	m.ComparedTopK = topK
	m.CompareLogprobDiff = true
	m.CompareRankDelta = true
	m.CompareTopKJaccard = true
	m.CompareUnionJS = true
	snap.VerificationThresholds.PassMinFiniteCount = 1
	return snap
}

// d4RealDiskPersistence mirrors daemon.evidenceWorkerPersistence over a real
// PebbleDB store.Store and filesystem evidence.Store (with real file fsync,
// directory fsync, and PebbleDB index batch commits) so baseline vs post-D4
// loopback numbers reflect genuine Linux disk durability overhead.
type d4RealDiskPersistence struct {
	*recordingPersistence
	mu             sync.Mutex
	db             *store.Store
	evStore        *evidence.Store
	taskHash       codec.Hash
	scopeHash      codec.Hash
	sessionID      string
	taskID         string
	batchSupported bool
}

func (p *d4RealDiskPersistence) commitManifestLocked(ctx context.Context) error {
	rec, err := layout.GetInferRecord(ctx, p.db, layout.StoredHash(p.taskHash))
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		return err
	}
	ev := layout.Evidence{TaskID: p.taskID, SessionID: p.sessionID}
	return layout.MergeInferWithEvidence(ctx, p.db, layout.StoredHash(p.taskHash), rec, ev)
}

func (p *d4RealDiskPersistence) WriteEvidence(ctx context.Context, r EvidenceRecord) error {
	if _, err := p.evStore.Write(ctx, evidence.WriteRequest{
		TaskHash:  p.scopeHash,
		SessionID: p.sessionID,
		TaskID:    r.TaskID,
		Kind:      r.Kind,
		Data:      r.Data,
	}); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.batchSupported && strings.HasPrefix(r.Kind, OutputStreamFramePrefix) {
		return nil
	}
	return p.commitManifestLocked(ctx)
}

func (p *d4RealDiskPersistence) WriteEvidenceBatch(ctx context.Context, records []EvidenceRecord) error {
	if len(records) == 0 {
		return nil
	}
	var storeAny any = p.evStore
	batcher, ok := storeAny.(optionalEvidenceStoreBatcher)
	if !ok {
		for _, r := range records {
			if err := p.WriteEvidence(ctx, r); err != nil {
				return err
			}
		}
		return nil
	}
	reqs := make([]evidence.WriteRequest, len(records))
	onlyFrames := true
	for i, r := range records {
		reqs[i] = evidence.WriteRequest{
			TaskHash:  p.scopeHash,
			SessionID: p.sessionID,
			TaskID:    r.TaskID,
			Kind:      r.Kind,
			Data:      r.Data,
		}
		if !strings.HasPrefix(r.Kind, OutputStreamFramePrefix) {
			onlyFrames = false
		}
	}
	if _, err := batcher.WriteBatch(ctx, reqs); err != nil {
		return err
	}
	if onlyFrames {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitManifestLocked(ctx)
}

func (p *d4RealDiskPersistence) ReadArtifact(ctx context.Context, taskID, kind string) ([]byte, error) {
	data, err := p.evStore.ReadTaskKind(ctx, p.scopeHash, kind)
	if errors.Is(err, evidence.ErrArtifactNotFound) {
		return p.recordingPersistence.ReadArtifact(ctx, taskID, kind)
	}
	return data, err
}

func (p *d4RealDiskPersistence) OutputStreamFrames(ctx context.Context, _ string) ([]builderclient.OutputChunk, error) {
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

func (p *d4RealDiskPersistence) CheckpointInferOutput(ctx context.Context, taskID string, output, tokenIDs, positionValues []byte, cp InferOutputCheckpoint) error {
	for _, item := range []struct {
		kind       string
		data       []byte
		allowEmpty bool
	}{
		{kind: "worker-output", data: output, allowEmpty: true},
		{kind: "worker-token-ids-material", data: tokenIDs},
		{kind: "worker-position-values-material", data: positionValues, allowEmpty: true},
		{kind: "worker-output-descriptor", data: cp.DescriptorJSON},
	} {
		if _, err := p.evStore.Write(ctx, evidence.WriteRequest{
			TaskHash:   p.scopeHash,
			SessionID:  p.sessionID,
			TaskID:     taskID,
			Kind:       item.kind,
			Data:       item.data,
			AllowEmpty: item.allowEmpty,
		}); err != nil {
			return err
		}
	}
	if err := p.recordingPersistence.CheckpointInferOutput(ctx, taskID, output, tokenIDs, positionValues, cp); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.commitManifestLocked(ctx)
}

func (p *d4RealDiskPersistence) CheckpointInferReceipt(ctx context.Context, r InferReceiptCheckpoint) error {
	kind := "worker-infer-receipt:" + r.MaterialDigest
	if _, err := p.evStore.Write(ctx, evidence.WriteRequest{
		TaskHash:  p.scopeHash,
		SessionID: p.sessionID,
		TaskID:    r.TaskID,
		Kind:      kind,
		Data:      r.Payload,
	}); err != nil {
		return err
	}
	return p.recordingPersistence.CheckpointInferReceipt(ctx, r)
}

func (p *d4RealDiskPersistence) PublishWorkerBundle(ctx context.Context, taskID string, kind nodewire.EvidenceKind, manifest []byte, artifacts [][]byte) error {
	var id evidence.BundleID
	switch kind {
	case nodewire.EvidenceKindWorkerTokenOpening:
		id = evidence.WorkerTokenBundle(p.scopeHash)
	case nodewire.EvidenceKindWorkerValueOpening:
		id = evidence.WorkerValueBundle(p.scopeHash)
	case nodewire.EvidenceKindWorkerAnchorOpening:
		id = evidence.WorkerAnchorBundle(p.scopeHash)
	default:
		return fmt.Errorf("unexpected bundle kind %d", kind)
	}
	if _, err := p.evStore.PublishBundle(ctx, evidence.BundleRequest{
		ID:        id,
		Manifest:  manifest,
		Artifacts: artifacts,
	}); err != nil {
		return err
	}
	return p.recordingPersistence.PublishWorkerBundle(ctx, taskID, kind, manifest, artifacts)
}

type d4DistSummary struct {
	Mean float64 `json:"mean"`
	P50  float64 `json:"p50"`
	P95  float64 `json:"p95"`
	P99  float64 `json:"p99,omitempty"`
}

func summarizeD4Samples(samples []float64, includeP99 bool) d4DistSummary {
	if len(samples) == 0 {
		return d4DistSummary{}
	}
	sorted := append([]float64(nil), samples...)
	sort.Float64s(sorted)
	var sum float64
	for _, v := range sorted {
		sum += v
	}
	pct := func(q float64) float64 {
		idx := int(math.Ceil(q*float64(len(sorted)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(sorted) {
			idx = len(sorted) - 1
		}
		return math.Round(sorted[idx]*1000) / 1000
	}
	out := d4DistSummary{
		Mean: math.Round((sum/float64(len(sorted)))*1000) / 1000,
		P50:  pct(0.50),
		P95:  pct(0.95),
	}
	if includeP99 {
		out.P99 = pct(0.99)
	}
	return out
}

func inferStreamFrameCarriesLogprobs() bool {
	ft := reflect.TypeOf(modelservice.InferStreamFrame{})
	for i := 0; i < ft.NumField(); i++ {
		if strings.Contains(strings.ToLower(ft.Field(i).Name), "logprob") {
			return true
		}
	}
	return false
}

func buildD4CompletionSSELines(tokens int, topK int, tokenText string) ([][]byte, int) {
	lines := make([][]byte, 0, tokens+1)
	var totalBytes int
	for i := 0; i < tokens; i++ {
		tokID := 100 + i
		row := make(modelservice.TopLogprobRow, 0, topK)
		row = append(row, modelservice.TopLogprob{Token: fmt.Sprintf("token_id:%d", tokID), Logprob: -0.125})
		for k := 1; k < topK; k++ {
			row = append(row, modelservice.TopLogprob{Token: fmt.Sprintf("token_id:%d", 900000+k), Logprob: -0.5 - float64(k)*0.25})
		}
		payload, _ := json.Marshal(map[string]any{
			"choices": []any{map[string]any{
				"text":             tokenText,
				"finish_reason":    nil,
				"prompt_token_ids": []int{11, 22, 33},
				"token_ids":        []int{tokID},
				"logprobs": map[string]any{
					"token_logprobs": []float64{-0.125},
					"top_logprobs":   []modelservice.TopLogprobRow{row},
				},
			}},
		})
		frame := append([]byte("data: "), payload...)
		frame = append(frame, '\n', '\n')
		totalBytes += len(frame)
		lines = append(lines, frame)
	}
	eosRow := make(modelservice.TopLogprobRow, 0, topK)
	eosRow = append(eosRow, modelservice.TopLogprob{Token: "token_id:2", Logprob: -0.05})
	for k := 1; k < topK; k++ {
		eosRow = append(eosRow, modelservice.TopLogprob{Token: fmt.Sprintf("token_id:%d", 900000+k), Logprob: -0.5 - float64(k)*0.25})
	}
	eosPayload, _ := json.Marshal(map[string]any{
		"choices": []any{map[string]any{
			"text":          "",
			"finish_reason": "stop",
			"token_ids":     []int{2},
			"logprobs": map[string]any{
				"token_logprobs": []float64{-0.05},
				"top_logprobs":   []modelservice.TopLogprobRow{eosRow},
			},
		}},
	})
	eosFrame := append([]byte("data: "), eosPayload...)
	eosFrame = append(eosFrame, '\n', '\n')
	totalBytes += len(eosFrame)
	lines = append(lines, eosFrame)
	return lines, totalBytes / tokens
}

// TestD4LoopbackOverheadReport measures Cortex's own loopback streaming TTFT,
// per-token streaming hot-path overhead, end-to-end receipt barrier overhead,
// and 64-concurrent-request TCP connection reuse over real PebbleDB + disk
// fsync persistence. Set CORTEX_D4_BENCH=1 to execute the 24-run benchmark.
func TestD4LoopbackOverheadReport(t *testing.T) {
	if os.Getenv("CORTEX_D4_BENCH") == "" {
		t.Skip("set CORTEX_D4_BENCH=1 to run the D4 loopback overhead benchmark")
	}

	const (
		warmupRuns   = 2
		measuredRuns = 24
		tokensPerRun = 128
		tokenText    = " token-stream-payload-0123456789a" // 33 bytes/token -> 23 frames/run at floor=1
	)

	for _, topK := range []int{20, 5} {
		t.Run(fmt.Sprintf("top_k_%d", topK), func(t *testing.T) {
			servedModel := fmt.Sprintf("bench/qwen3-topk-%d", topK)
			modelID := codec.HashBytes([]byte("huggingface:" + servedModel)).String()
			sseFrames, upstreamBytesPerToken := buildD4CompletionSSELines(tokensPerRun, topK, tokenText)

			var firstFlushUnixNano atomic.Int64
			var engineEmitDurationNano atomic.Int64
			var probeNewConns atomic.Int32
			var countConns atomic.Bool

			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/health":
					w.Header().Set("Content-Type", "application/json")
					_, _ = w.Write([]byte(`{"status":"ok"}`))
				case "/v1/models":
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"id": servedModel}}})
				case "/metrics":
					w.Header().Set("Content-Type", "text/plain; version=0.0.4")
					_, _ = w.Write([]byte("vllm:num_requests_running 0\nvllm:num_requests_waiting 0\n"))
				case "/v1/completions":
					w.Header().Set("Content-Type", "text/event-stream")
					flusher := w.(http.Flusher)
					var emitStart time.Time
					for idx, frame := range sseFrames {
						if idx == 0 {
							firstFlushUnixNano.Store(time.Now().UnixNano())
							_, _ = w.Write(frame)
							flusher.Flush()
							emitStart = time.Now()
							continue
						}
						_, _ = w.Write(frame)
						flusher.Flush()
					}
					_, _ = w.Write([]byte("data: [DONE]\n\n"))
					flusher.Flush()
					engineEmitDurationNano.Store(time.Since(emitStart).Nanoseconds())
				default:
					http.NotFound(w, r)
				}
			}))
			srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew && countConns.Load() {
					probeNewConns.Add(1)
				}
			}
			srv.Start()
			defer srv.Close()

			benchDir := t.TempDir()
			db, err := store.Open(context.Background(), filepath.Join(benchDir, "cortex.kv"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			evStore, err := evidence.NewStore(filepath.Join(benchDir, "evidence"), db)
			if err != nil {
				t.Fatal(err)
			}
			var storeAny any = evStore
			_, hasBatcher := storeAny.(optionalEvidenceStoreBatcher)

			svc := modelservice.NewLocalService(srv.URL, "d4-bench-svc", 16, 30*time.Second, 5*time.Second)
			if err := svc.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
				t.Fatal(err)
			}
			svc.SetStreamInference(true)
			svc.SetProfileResolver(d4BenchProfileResolver{snapshot: d4BenchProfileSnapshot(modelID, uint32(topK))})
			svc.SetOutputDecodingSource(d4BenchOutputDecodingSource{})

			// Measure 64 concurrent probes (4 waves * 16 concurrent Health calls)
			// before the inference runs to quantify loopback TCP connection churn.
			probeNewConns.Store(0)
			probeSvc := modelservice.NewLocalService(srv.URL, "d4-pool-64", 16, 30*time.Second, 5*time.Second)
			if err := probeSvc.BindModel(modelID, modelservice.LocalModelProvider, servedModel); err != nil {
				t.Fatal(err)
			}
			countConns.Store(true)
			probe64Start := time.Now()
			for wave := 0; wave < 4; wave++ {
				var wg sync.WaitGroup
				ready := make(chan struct{})
				errs := make(chan error, 16)
				for i := 0; i < 16; i++ {
					wg.Add(1)
					go func() {
						defer wg.Done()
						<-ready
						hResp, hErr := probeSvc.Health(context.Background(), modelservice.HealthRequest{})
						if hErr != nil {
							errs <- hErr
						} else if !hResp.Healthy {
							errs <- fmt.Errorf("unhealthy probe response: %+v", hResp.Error)
						}
					}()
				}
				close(ready)
				wg.Wait()
				close(errs)
				for hErr := range errs {
					t.Fatalf("Health probe failed: %v", hErr)
				}
			}
			probeWallMS := math.Round((float64(time.Since(probe64Start).Nanoseconds())/1e6)*1e6) / 1e6
			countConns.Store(false)
			newTCPConns64 := int(probeNewConns.Load())

			var (
				ttftAddedUS     []float64
				loopbackTTFTMS  []float64
				streamPerTokUS  []float64
				e2ePerTokUS     []float64
				observedFrames  int
			)

			for run := 0; run < warmupRuns+measuredRuns; run++ {
				h, _, _ := generationBoundHarness(t, uint64(tokensPerRun+16), modelID)
				enableEvidenceSchema(&h)
				h.worker.cfg.RequiredTopK = uint32(topK)
				h.worker.cfg.StreamLimits = &chainclient.OutputStreamLimitsSnapshot{
					MinOutputStreamFrameBytes: 1,
					MaxOutputMMRLeaves:        4096,
				}
				h.worker.cfg.Model = svc
				h.worker.cfg.ModelServiceID = "d4-bench-svc"

				event := finalizedTask()
				event.ModelID = modelID
				h.snapshotReader.seedFrom(event)

				runTag := fmt.Sprintf("topk-%d-run-%d", topK, run)
				ticketHash := codec.HashWithDomain("D4_BENCH_TICKET_HASH", []byte(runTag))
				h.worker.cfg.DispatchTicketHash = ticketHash
				dbTaskKey := codec.HashWithDomain("D4_BENCH_INFER_RECORD", []byte(runTag))
				canonicalTaskHash := codec.Hash(workerTestServedTaskFacts(event.TaskID).AcceptedTaskHash)

				if err := layout.InferAssignmentBatch(
					context.Background(),
					db,
					layout.StoredHash(dbTaskKey),
					layout.TaskRecord{SessionID: event.SessionID},
					layout.InferRecord{
						TaskID:             event.TaskID,
						DispatchTicketHash: layout.StoredHash(ticketHash),
						Stage:              layout.StageQueued,
					},
				); err != nil {
					t.Fatal(err)
				}

				scopeHash := codec.Hash(layout.DispatchEvidenceScope(
					layout.StoredHash(canonicalTaskHash),
					layout.StoredHash(ticketHash),
				))
				diskP := &d4RealDiskPersistence{
					recordingPersistence: h.persistence,
					db:                   db,
					evStore:              evStore,
					taskHash:             dbTaskKey,
					scopeHash:            scopeHash,
					sessionID:            event.SessionID,
					taskID:               event.TaskID,
					batchSupported:       hasBatcher,
				}
				h.worker.cfg.Persistence = diskP

				var (
					frameCount     int
					firstSendNano  int64
					lastSendNano   int64
				)
				data := &observedTaskData{recordingTaskData: h.taskData}
				data.onSend = func(builderclient.OutputChunk) error {
					now := time.Now().UnixNano()
					if frameCount == 0 {
						firstSendNano = now
					}
					lastSendNano = now
					frameCount++
					return nil
				}
				h.worker.cfg.TaskData = data

				runStart := time.Now()
				if _, err := h.worker.HandleAssignmentFinalized(context.Background(), event); err != nil {
					t.Fatalf("run %d HandleAssignmentFinalized failed: %v", run, err)
				}
				runWallNano := time.Since(runStart).Nanoseconds()

				if run < warmupRuns {
					continue
				}

				observedFrames = frameCount
				firstEngineNano := firstFlushUnixNano.Load()
				engineRestNano := engineEmitDurationNano.Load()
				totalEngineNano := (firstEngineNano - runStart.UnixNano()) + engineRestNano
				if totalEngineNano < 0 {
					totalEngineNano = engineRestNano
				}

				ttftUS := float64(firstSendNano-firstEngineNano) / 1e3
				totalTTFTMS := float64(firstSendNano-runStart.UnixNano()) / 1e6
				streamNetNano := (lastSendNano - firstEngineNano) - engineRestNano
				if streamNetNano < 0 {
					streamNetNano = 0
				}
				e2eNetNano := runWallNano - totalEngineNano
				if e2eNetNano < 0 {
					e2eNetNano = 0
				}

				ttftAddedUS = append(ttftAddedUS, ttftUS)
				loopbackTTFTMS = append(loopbackTTFTMS, totalTTFTMS)
				streamPerTokUS = append(streamPerTokUS, (float64(streamNetNano)/1e3)/float64(tokensPerRun))
				e2ePerTokUS = append(e2ePerTokUS, (float64(e2eNetNano)/1e3)/float64(tokensPerRun))
			}

			report := map[string]any{
				"cortex_per_token_e2e_with_receipt_us": summarizeD4Samples(e2ePerTokUS, false),
				"cortex_per_token_stream_overhead_us":  summarizeD4Samples(streamPerTokUS, false),
				"cortex_ttft_added_us":                 summarizeD4Samples(ttftAddedUS, true),
				"downstream_bytes_per_token":           len(tokenText),
				"frames_per_run":                       observedFrames,
				"infer_stream_frame_has_logprob":       inferStreamFrameCarriesLogprobs(),
				"loopback_total_ttft_ms":               summarizeD4Samples(loopbackTTFTMS, false),
				"pool_64_concurrent_reqs_new_tcp_conns": newTCPConns64,
				"pool_64_concurrent_reqs_wall_ms":      probeWallMS,
				"runs":                                 measuredRuns,
				"tokens_per_run":                       tokensPerRun,
				"top_k":                                topK,
				"upstream_sse_bytes_per_token":         upstreamBytesPerToken,
			}
			encoded, err := json.MarshalIndent(report, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			fmt.Println(string(encoded))
		})
	}
}
