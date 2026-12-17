package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/worker"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type mm7FakeEnvClassChain struct {
	*mm7FakeV1Chain
	declared        bool
	envClassID      string
	allowedForModel bool
}

func (c *mm7FakeEnvClassChain) OperatorEnvClass(_ context.Context, _ string, _ []byte) (*taskv1.QueryOperatorEnvClassResponse, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp := &taskv1.QueryOperatorEnvClassResponse{
		Declared:        c.declared,
		AllowedForModel: c.allowedForModel,
		Height:          c.height,
	}
	if c.declared {
		resp.State = &taskv1.OperatorEnvClassState{EnvClassId: c.envClassID}
	}
	return resp, nil
}

// TestMM7PendingDeletesPersistOfflineRestartAndAutoClear verifies D-9:
//  1. Worker online during generation -> stage exists on worker;
//  2. Worker offline during DestroyMM7Stage -> entry is atomically persisted to
//     filepath.Join(stateDir, "mm7_pending_deletes.json") BEFORE DELETE runs and
//     retained with attempts=1, exponential backoff next_retry_unix;
//  3. cortexd restarts (NewDiffusionWorker on same stateDir reloads mm7_pending_deletes.json);
//  4. Worker comes back online -> background retry loop automatically issues
//     DELETE /internal/ivc/stage/{order_id}, receives HTTP 200 (and 404 for a second
//     idempotent entry), deletes the worker stage, and clears mm7_pending_deletes.json!
func TestMM7PendingDeletesPersistOfflineRestartAndAutoClear(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	port := freeLoopbackPort(t)
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	baseURL := "http://" + addr

	regJSON := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("44", 32) + `",
  "models": {
    "illustrious-xl": {
      "kind": "image",
      "worker_model": "illustrious-xl",
      "calls_per_step": 2,
      "guidance_milli_min": 7000,
      "guidance_milli_max": 7000,
      "specs": [
        {"width": 512, "height": 512, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 100}
      ]
    }
  }
}`
	regDir := t.TempDir()
	regPath := filepath.Join(regDir, "registry.json")
	_ = os.WriteFile(regPath, []byte(regJSON), 0o600)
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	regHash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["illustrious-xl"])

	var (
		mu         sync.Mutex
		stages     = map[string][]byte{}
		deleteHits atomic.Int32
	)
	outPNG := buildCanonicalRGB8PNG(32, 32)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(imgvid.HeaderMM7Token) != testMM7LoopbackSecret {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == imgvid.MM7ReadyzPath:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":                            true,
				"models":                        []string{"illustrious-xl"},
				"recompute_backend":             "production_gpu",
				"guidance_milli_by_model":       map[string]int64{"illustrious-xl": 7000},
				"accepting_ivc_orders":          true,
				"startup_lora_warmup_completed": true,
				"registration_hash":             "0x" + regHash,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			oid := r.Header.Get(imgvid.HeaderMM7OrderID)
			hdrJSON, _ := json.Marshal(map[string]any{
				"order_id":     oid,
				"model_id":     "illustrious-xl",
				"tensor_dtype": "fp32",
				"images":       []map[string]any{{"seed": 42}},
			})
			var op []byte
			op = append(op, imgvid.MM7MagicIVOP1V21...)
			op = binary.BigEndian.AppendUint32(op, uint32(len(hdrJSON)))
			op = append(op, hdrJSON...)
			op = append(op, 0x01, 0x02, 0x03, 0x04)
			sum := sha256.Sum256(op)
			mu.Lock()
			stages[oid] = op
			mu.Unlock()
			w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(op)))
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(outPNG)}}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
			oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			mu.Lock()
			op, ok := stages[oid]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sum := sha256.Sum256(op)
			w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			_, _ = w.Write(op)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
			oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			deleteHits.Add(1)
			mu.Lock()
			_, ok := stages[oid]
			delete(stages, oid)
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "destroyed": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})

	startServer := func() *http.Server {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("listen %s: %v", addr, err)
		}
		srv := &http.Server{Handler: handler}
		go func() { _ = srv.Serve(ln) }()
		return srv
	}

	srv1 := startServer()

	stateDir := t.TempDir()
	var clockMu sync.Mutex
	curNow := time.Unix(1700000000, 0).UTC()
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		curNow = curNow.Add(d)
		clockMu.Unlock()
	}

	chain := newMM7FakeV1Chain()
	newWorker := func() *DiffusionWorker {
		w, wErr := NewDiffusionWorker(DiffusionWorkerConfig{
			MM7Loopback: &imgvid.MM7LoopbackClient{
				BaseURL:                        baseURL,
				Secret:                         testMM7LoopbackSecret,
				FetchTimeout:                   500 * time.Millisecond,
				AllowInsecurePlainHTTPForTests: true,
			},
			Registry:  registry,
			StateDir:  stateDir,
			Operator:  "trueopen1worker",
			Chain:     chain,
			PollEvery: 50 * time.Millisecond,
			Now:       nowFn,
		})
		if wErr != nil {
			t.Fatal(wErr)
		}
		return w
	}

	dw1 := newWorker()
	order1 := strings.Repeat("a1", 32)
	order2 := strings.Repeat("b2", 32)
	orderInput := []byte(`{"prompt":"1girl","negative_prompt":"","seed":"42","guidance_milli":7000}`)
	_, err = dw1.Generator(regHash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    order1,
		SessionID: strings.Repeat("11", 32),
		Input:     orderInput,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
		},
	})
	if err != nil {
		t.Fatalf("GenerateDiffusion: %v", err)
	}

	// Shut worker server down BEFORE DestroyMM7Stage runs!
	_ = srv1.Close()

	dw1.DestroyMM7Stage(ctx, order1, "unsampled_draw_worker_offline")
	dw1.DestroyMM7Stage(ctx, order2, "already_absent_404_check")

	pendingPath := filepath.Join(stateDir, "mm7_pending_deletes.json")
	rawPending, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatalf("expected mm7_pending_deletes.json to exist on disk: %v", err)
	}
	var diskEntries []MM7PendingDeleteEntry
	if err := json.Unmarshal(rawPending, &diskEntries); err != nil || len(diskEntries) != 2 {
		t.Fatalf("expected 2 persisted pending deletes on disk, got %d (%s, err=%v)", len(diskEntries), rawPending, err)
	}
	if diskEntries[0].OrderID != order1 || diskEntries[0].Model != "illustrious-xl" || diskEntries[0].Attempts != 1 || diskEntries[0].NextRetryUnix != diskEntries[0].EnqueuedUnix+2 {
		t.Fatalf("unexpected persisted entry[0]: %+v", diskEntries[0])
	}

	// Simulate cortexd restart: NewDiffusionWorker reloads mm7_pending_deletes.json!
	dw2 := newWorker()
	reloaded := dw2.PendingMM7Deletes()
	if len(reloaded) != 2 {
		t.Fatalf("expected 2 reloaded pending deletes after cortexd restart, got %+v", reloaded)
	}

	// Advance clock past the 2s exponential backoff and bring worker back online!
	advanceClock(3 * time.Second)
	srv2 := startServer()
	defer srv2.Close()

	runCtx, stopRun := context.WithCancel(ctx)
	runDone := make(chan error, 1)
	go func() { runDone <- dw2.Run(runCtx) }()

	deadline := time.Now().Add(5 * time.Second)
	cleared := false
	for time.Now().Before(deadline) {
		if len(dw2.PendingMM7Deletes()) == 0 {
			cleared = true
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	stopRun()
	<-runDone

	if !cleared {
		t.Fatalf("pending deletes did not auto-clear after worker came back online: %+v", dw2.PendingMM7Deletes())
	}
	mu.Lock()
	remainingStages := len(stages)
	mu.Unlock()
	if remainingStages != 0 {
		t.Fatalf("expected worker stage map to be empty after DELETE retry, got %d", remainingStages)
	}
	rawCleared, err := os.ReadFile(pendingPath)
	if err != nil {
		t.Fatal(err)
	}
	var afterEntries []MM7PendingDeleteEntry
	if err := json.Unmarshal(rawCleared, &afterEntries); err != nil || len(afterEntries) != 0 {
		t.Fatalf("expected mm7_pending_deletes.json cleared to [], got %s (err=%v)", rawCleared, err)
	}
}

// TestMM7ServesProfileFailClosedAndOperatorEnvClassOnChain verifies D-9, E-1, E-5, E-7, E-8:
// ServesProfile fails closed when readyz.models is empty, missing worker_model,
// recompute_backend != "production_gpu", guidance_milli_by_model != 7000,
// lora_whitelist_sha256s misses a catalog SHA-256, accepting_ivc_orders == false,
// OperatorEnvClass mismatches on chain, or profile is video (E-7).
func TestMM7ServesProfileFailClosedAndOperatorEnvClassOnChain(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	loraBytes, loraSHA := buildValidSafetensorsLoRA()
	if err := os.WriteFile(filepath.Join(dir, "p1.safetensors"), loraBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	catPath := filepath.Join(dir, "lora_catalog.yaml")
	catYAML := fmt.Sprintf("lora_root: %s\nloras:\n  - lora_id: p1-style\n    filename: p1.safetensors\n    sha256: %s\n    compatible_models: [\"illustrious-xl\"]\n    default_weight: 0.80\n    max_weight: 1.50\n", dir, loraSHA)
	_ = os.WriteFile(catPath, []byte(catYAML), 0o600)
	cat, err := imgvid.LoadMM7LoraCatalog(catPath)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	readyBody := map[string]any{
		"ok":                      true,
		"models":                  []string{"illustrious-xl"},
		"recompute_backend":       "production_gpu",
		"guidance_milli_by_model": map[string]int64{"illustrious-xl": 7000},
		"lora_whitelist_sha256s":  []string{loraSHA},
		"accepting_ivc_orders":    true,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(imgvid.HeaderMM7Token) != testMM7LoopbackSecret {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		mu.Lock()
		body, _ := json.Marshal(readyBody)
		mu.Unlock()
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	envID := strings.Repeat("55", 32)
	regJSON := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + envID + `",
  "models": {
    "illustrious-xl": {
      "kind": "image",
      "worker_model": "illustrious-xl",
      "calls_per_step": 2,
      "order_input": {
        "form": "imgvid-ref-v1",
        "guidance_milli_min": 7000,
        "guidance_milli_max": 7000,
        "negative_prompt": "nullable",
        "allow_null_negative_prompt": true,
        "allow_strength_milli": true,
        "reference": {"format": "image-10mb"},
        "lora": {
          "form": "imgvid-lora-v1",
          "max_loras": 4,
          "scale_milli_min": 1,
          "scale_milli_max": 1500,
          "apply": "peft",
          "file": {"format": "safetensors-lora-v1", "max_bytes": 67108864}
        }
      },
      "specs": [
        {"width": 1024, "height": 1024, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 100, "references": 0, "loras": 1}
      ]
    },
    "wan-video": {
      "kind": "video",
      "worker_model": "wan-video",
      "calls_per_step": 1,
      "specs": [
        {"width": 832, "height": 480, "frames": 17, "steps": 20, "batch_cap": 1, "work_units": 900}
      ]
    },
    "flux-dev-fp8": {
      "kind": "image",
      "worker_model": "flux-dev-fp8",
      "calls_per_step": 1,
      "guidance_milli_min": 3500,
      "guidance_milli_max": 3500,
      "specs": [
        {"width": 1024, "height": 1024, "frames": null, "steps": 20, "batch_cap": 1, "work_units": 500}
      ]
    }
  }
}`
	regPath := filepath.Join(dir, "registry.json")
	_ = os.WriteFile(regPath, []byte(regJSON), 0o600)
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	p1RegHash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["illustrious-xl"])
	vidRegHash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["wan-video"])
	nonP1ImgRegHash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["flux-dev-fp8"])
	modelIDHex := strings.Repeat("99", 32)
	mu.Lock()
	readyBody["startup_lora_warmup_completed"] = true
	readyBody["registration_hash"] = "0x" + p1RegHash
	mu.Unlock()

	chain := &mm7FakeEnvClassChain{
		mm7FakeV1Chain:  newMM7FakeV1Chain(),
		declared:        true,
		envClassID:      envID,
		allowedForModel: true,
	}
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{
			BaseURL:                        srv.URL,
			Secret:                         testMM7LoopbackSecret,
			LoraCatalog:                    cat,
			AllowInsecurePlainHTTPForTests: true,
			// AllowTestRecomputeBackend intentionally left FALSE (production default)!
		},
		Registry: registry,
		StateDir: filepath.Join(dir, "state"),
		Operator: "trueopen1p1worker",
		Chain:    chain,
	})
	if err != nil {
		t.Fatal(err)
	}

	makeSnap := func(regHash string) chainclient.CurrentProfileSnapshot {
		var s chainclient.CurrentProfileSnapshot
		s.ModelID = "0x" + modelIDHex
		s.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
		s.VerificationProfile.EvidenceSchema.SchemaVersion = 1
		s.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
			EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
			CommitmentSchemaVersion: 3,
			MaxEncodedSizeBytes:     chainclient.NewUint64String(176 << 20),
			RegistrationHash:        regHash,
		}}
		return s
	}

	// 1. Healthy production_gpu readyz + matching on-chain OperatorEnvClass passes!
	if err := dw.Probe(ctx); err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if err := dw.ServesProfile(makeSnap(p1RegHash)); err != nil {
		t.Fatalf("expected healthy P1 ServesProfile to pass: %v", err)
	}

	// 2. E-7 & 中-1: Video profile AND non-P1 image profile are strictly refused on P1 loopback!
	if err := dw.ServesProfile(makeSnap(vidRegHash)); err == nil || !strings.Contains(err.Error(), "video") {
		t.Fatalf("E-7: expected video profile refusal, got %v", err)
	}
	if err := dw.ServesProfile(makeSnap(nonP1ImgRegHash)); err == nil || !strings.Contains(err.Error(), "non-P1") {
		t.Fatalf("中-1: expected non-P1 image profile refusal on P1 loopback, got %v", err)
	}

	// 3. Each readyz violation fails closed!
	setAndProbe := func(mut func(map[string]any)) error {
		mu.Lock()
		readyBody = map[string]any{
			"ok":                            true,
			"models":                        []string{"illustrious-xl"},
			"recompute_backend":             "production_gpu",
			"guidance_milli_by_model":       map[string]int64{"illustrious-xl": 7000},
			"lora_whitelist_sha256s":        []string{loraSHA},
			"accepting_ivc_orders":          true,
			"startup_lora_warmup_completed": true,
			"registration_hash":             "0x" + p1RegHash,
		}
		mut(readyBody)
		mu.Unlock()
		if pErr := dw.Probe(ctx); pErr != nil {
			return pErr
		}
		return dw.ServesProfile(makeSnap(p1RegHash))
	}

	if err := setAndProbe(func(m map[string]any) { m["models"] = []string{} }); err == nil || !strings.Contains(err.Error(), "empty readyz.models") {
		t.Fatalf("expected empty readyz.models rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) { m["models"] = []string{"other-model"} }); err == nil || !strings.Contains(err.Error(), "does not serve model") {
		t.Fatalf("expected missing worker_model rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) { m["recompute_backend"] = "deterministic_z64" }); err == nil || !strings.Contains(err.Error(), "production_gpu") {
		t.Fatalf("expected non-production_gpu rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) { delete(m, "recompute_backend") }); err == nil || !strings.Contains(err.Error(), "production_gpu") {
		t.Fatalf("expected missing recompute_backend rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) { m["guidance_milli_by_model"] = map[string]int64{"illustrious-xl": 5000} }); err == nil || !strings.Contains(err.Error(), "guidance_milli_by_model") {
		t.Fatalf("expected mismatched guidance_milli_by_model rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) { m["lora_whitelist_sha256s"] = []string{} }); err == nil || !strings.Contains(err.Error(), "lora_whitelist_sha256s") {
		t.Fatalf("expected incomplete lora_whitelist_sha256s rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) {
		m["accepting_ivc_orders"] = false
		m["backpressure_reason"] = "verify_backlog_high"
	}); err == nil || !strings.Contains(err.Error(), "accepting_ivc_orders=false") {
		t.Fatalf("expected accepting_ivc_orders=false backpressure pause, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) {
		m["startup_lora_warmup_completed"] = false
	}); err == nil || !strings.Contains(err.Error(), "startup_lora_warmup_completed") {
		t.Fatalf("R6-W1: expected startup_lora_warmup_completed=false rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) {
		delete(m, "startup_lora_warmup_completed")
	}); err == nil || !strings.Contains(err.Error(), "startup_lora_warmup_completed") {
		t.Fatalf("R6-W1: expected missing startup_lora_warmup_completed rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) {
		m["registration_hash"] = "0x" + strings.Repeat("aa", 32)
	}); err == nil || !strings.Contains(err.Error(), "registration_hash") {
		t.Fatalf("R6-W1: expected mismatched registration_hash rejection, got %v", err)
	}
	if err := setAndProbe(func(m map[string]any) {
		delete(m, "registration_hash")
	}); err == nil || !strings.Contains(err.Error(), "registration_hash") {
		t.Fatalf("R6-W1: expected missing registration_hash rejection, got %v", err)
	}
	if err := setAndProbe(func(map[string]any) {}); err != nil {
		t.Fatalf("expected ServesProfile recovery once backpressure clears: %v", err)
	}

	// 4. E-8: VerifyOperatorEnvClassOnChain rejections (undeclared, wrong env_class_id, AllowedForModel=false)!
	chain.mu.Lock()
	chain.allowedForModel = false
	chain.mu.Unlock()
	if err := dw.ServesProfile(makeSnap(p1RegHash)); err == nil || !strings.Contains(err.Error(), "allowed_for_model") {
		t.Fatalf("expected AllowedForModel=false rejection, got %v", err)
	}
	chain.mu.Lock()
	chain.allowedForModel = true
	chain.envClassID = strings.Repeat("ee", 32)
	chain.mu.Unlock()
	if err := dw.ServesProfile(makeSnap(p1RegHash)); err == nil || !strings.Contains(err.Error(), "env_class_id") {
		t.Fatalf("expected env_class_id mismatch rejection, got %v", err)
	}
	chain.mu.Lock()
	chain.declared = false
	chain.mu.Unlock()
	if err := dw.ServesProfile(makeSnap(p1RegHash)); err == nil || !strings.Contains(err.Error(), "not declared") {
		t.Fatalf("expected undeclared operator env_class rejection, got %v", err)
	}
	chain.mu.Lock()
	chain.declared = true
	chain.envClassID = envID
	chain.allowedForModel = true
	chain.mu.Unlock()
	if err := dw.ServesProfile(makeSnap(p1RegHash)); err != nil {
		t.Fatalf("expected ServesProfile to succeed once OperatorEnvClass matches again: %v", err)
	}
}

// TestMM7R4P1HTTP451OrderRefusalDeletesStageWithoutRetry verifies E-16:
// When the worker's prompt guard or output safety classifier returns HTTP 451
// (Unavailable For Legal Reasons), cortexd maps it to a permanent non-retryable
// order refusal (not builderclient.IsRetryable) AND immediately deletes any
// staged material on the worker.
func TestMM7R4P1HTTP451OrderRefusalDeletesStageWithoutRetry(t *testing.T) {
	ctx := context.Background()
	var deleteCount atomic.Int32
	var lastDeletedID atomic.Value

	regJSON := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("55", 32) + `",
  "models": {
    "illustrious-xl": {
      "kind": "image",
      "worker_model": "illustrious-xl",
      "calls_per_step": 2,
      "guidance_milli_min": 7000,
      "guidance_milli_max": 7000,
      "specs": [
        {"width": 1024, "height": 1024, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 750}
      ]
    }
  }
}`
	regDir := t.TempDir()
	regPath := filepath.Join(regDir, "registry.json")
	_ = os.WriteFile(regPath, []byte(regJSON), 0o600)
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	regHash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["illustrious-xl"])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == imgvid.MM7ReadyzPath:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok":                            true,
				"models":                        []string{"illustrious-xl"},
				"recompute_backend":             "production_gpu",
				"guidance_milli_by_model":       map[string]int64{"illustrious-xl": 7000},
				"accepting_ivc_orders":          true,
				"startup_lora_warmup_completed": true,
				"registration_hash":             "0x" + regHash,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnavailableForLegalReasons) // 451
			_, _ = w.Write([]byte(`{"error":{"code":"content_policy_violation","message":"blocked by safety classifier"}}`))
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
			oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			deleteCount.Add(1)
			lastDeletedID.Store(oid)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"order_id":"` + oid + `","destroyed":true}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{
			BaseURL:                        srv.URL,
			Secret:                         testMM7LoopbackSecret,
			FetchTimeout:                   time.Second,
			AllowInsecurePlainHTTPForTests: true,
		},
		Registry: registry,
		StateDir: t.TempDir(),
		Operator: "trueopen1worker",
		Chain:    newMM7FakeV1Chain(),
	})
	if err != nil {
		t.Fatal(err)
	}

	orderID := strings.Repeat("c3", 32)
	_, genErr := dw.Generator(regHash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    orderID,
		SessionID: strings.Repeat("22", 32),
		Input:     []byte(`{"prompt":"blocked","negative_prompt":"","seed":"99","guidance_milli":7000}`),
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 750},
		},
	})
	if genErr == nil {
		t.Fatal("expected HTTP 451 order refusal error, got nil")
	}
	if !imgvid.IsServiceRefusal(genErr) || !imgvid.IsContentPolicyRefusal(genErr) || !errors.Is(genErr, imgvid.ErrMM7ContentPolicyRefused) {
		t.Fatalf("expected IsServiceRefusal, IsContentPolicyRefusal & ErrMM7ContentPolicyRefused for HTTP 451, got %v", genErr)
	}
	if builderclient.IsRetryable(genErr) {
		t.Fatalf("E-16: HTTP 451 must NOT be wrapped as retryable, got %v", genErr)
	}
	if deleteCount.Load() != 1 || lastDeletedID.Load() != orderID {
		t.Fatalf("E-16: expected immediate stage DELETE for %s (count=1), got count=%d id=%v", orderID, deleteCount.Load(), lastDeletedID.Load())
	}
	if len(dw.PendingMM7Deletes()) != 0 {
		t.Fatalf("expected empty pending deletes after successful stage DELETE, got %+v", dw.PendingMM7Deletes())
	}

	// 中-2: Verify TaskRunner halts immediately on HTTP 451 (AutoHalted=true,
	// HaltCode="CONTENT_POLICY_REFUSED", RetryCount=0, stage DELETEd) instead of
	// retrying 120 times!
	_, db := haltTestStore(t)
	runnerOrderID := strings.Repeat("d4", 32)
	taskHash := codec.HashBytes([]byte("mm7-451-autohalt-task"))
	seedInferTask(ctx, t, db, taskHash, store.InferTask{TaskID: runnerOrderID, SessionID: "sess-451", Stage: "queued"})

	var execCalls atomic.Int32
	runner := NewTaskRunner(TaskRunnerConfig{
		Store:            db,
		RetryDelay:       time.Nanosecond,
		MaxRetryAttempts: 120,
		InferExecutor: inferExecutorFunc(func(rctx context.Context, _ codec.Hash, task store.InferTask) (store.InferTask, bool, error) {
			execCalls.Add(1)
			_, rErr := dw.Generator(regHash).GenerateDiffusion(rctx, worker.DiffusionTask{
				TaskID:    task.TaskID,
				SessionID: strings.Repeat("33", 32),
				Input:     []byte(`{"prompt":"blocked by classifier","negative_prompt":"","seed":"99","guidance_milli":7000}`),
				Generation: nodewire.GenerationContext{
					TaskType: 5,
					Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 750},
				},
			})
			return task, false, rErr
		}),
	})
	for range 5 {
		if err := runner.RunOnce(ctx); err != nil {
			t.Fatalf("TaskRunner.RunOnce: %v", err)
		}
	}
	if execCalls.Load() != 1 {
		t.Fatalf("中-2: expected TaskRunner to call worker once on HTTP 451 (never retry 120x), got %d calls", execCalls.Load())
	}
	if deleteCount.Load() != 2 || lastDeletedID.Load() != runnerOrderID {
		t.Fatalf("中-2: expected immediate stage DELETE for %s, got deleteCount=%d last=%v", runnerOrderID, deleteCount.Load(), lastDeletedID.Load())
	}
	rec, err := layout.GetInferRecord(ctx, db, layout.StoredHash(taskHash))
	if err != nil {
		t.Fatalf("GetInferRecord: %v", err)
	}
	if !rec.AutoHalted || rec.HaltCode != "CONTENT_POLICY_REFUSED" || rec.RetryCount != 0 {
		t.Fatalf("中-2: expected AutoHalted=true HaltCode=CONTENT_POLICY_REFUSED RetryCount=0, got %#v", rec)
	}
}

type countingV1AuditChain struct {
	*mm7FakeV1Chain
	v1Queries atomic.Int32
}

func (c *countingV1AuditChain) V1AuditMaterial(ctx context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	c.v1Queries.Add(1)
	return c.mm7FakeV1Chain.V1AuditMaterial(ctx, taskID)
}

// TestMM7R5Low7StepV1AuditTaskGatedToMM7AndUnpinnedStageTTLCleanup verifies 低-7:
//  1. Non-MM7 Video DiffusionWorker nodes emit ZERO V1AuditMaterial chain queries per tick.
//  2. MM7 tasks with AuditKnown == false on chain still trigger RecordTTL cleanup
//     (destroying the unpinned worker stage via DELETE and removing the local record)
//     once RecordTTL expires.
func TestMM7R5Low7StepV1AuditTaskGatedToMM7AndUnpinnedStageTTLCleanup(t *testing.T) {
	ctx := context.Background()
	rawReg := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("77", 32) + `",
  "models": {
    "wan-video": {
      "kind": "video",
      "calls_per_step": 1,
      "specs": [{"width": 832, "height": 480, "frames": 17, "steps": 20, "batch_cap": 1, "work_units": 500}]
    },
    "illustrious-xl": {
      "kind": "image",
      "worker_model": "illustrious-xl",
      "anchor_tree_version": "ivc1_p1_v21",
      "calls_per_step": 2,
      "guidance_milli_min": 7000,
      "guidance_milli_max": 7000,
      "specs": [{"width": 1024, "height": 1024, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 750}]
    }
  }
}`
	dir := t.TempDir()
	regPath := filepath.Join(dir, "registry.json")
	_ = os.WriteFile(regPath, []byte(rawReg), 0o600)
	regSum := sha256.Sum256([]byte(rawReg))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Non-MM7 Video worker: Step must NOT query V1AuditMaterial!
	videoChain := &countingV1AuditChain{mm7FakeV1Chain: newMM7FakeV1Chain()}
	vidStateDir := filepath.Join(dir, "video-state")
	vidWorker, err := NewDiffusionWorker(DiffusionWorkerConfig{
		Service:       &imgvid.Service{BaseURL: "http://127.0.0.1:18999"},
		Registry:      registry,
		StateDir:      vidStateDir,
		PublicBaseURL: "https://video.example/ivc",
		Operator:      "trueopen1videoworker",
		Chain:         videoChain,
		RecordTTL:     time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	vidTaskID := strings.Repeat("e1", 32)
	if err := vidWorker.tasks.putIfAbsent(diffusionTaskRecord{
		TaskID:      vidTaskID,
		Model:       "wan-video",
		RecordedAt:  time.Now().UTC(),
		MM7Loopback: false,
	}); err != nil {
		t.Fatal(err)
	}
	if err := vidWorker.Step(ctx); err != nil {
		t.Fatalf("video worker Step: %v", err)
	}
	if got := videoChain.v1Queries.Load(); got != 0 {
		t.Fatalf("低-7: expected 0 V1AuditMaterial chain queries on non-MM7 Video node, got %d", got)
	}

	// 2. MM7 worker with AuditKnown == false: once RecordTTL expires, stage is DELETEd and record removed!
	var deletedIDs sync.Map
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/") {
			oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			deletedIDs.Store(oid, true)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"order_id":"` + oid + `","destroyed":true}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var clockMu sync.Mutex
	curNow := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	nowFn := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curNow
	}

	mm7Chain := &countingV1AuditChain{mm7FakeV1Chain: newMM7FakeV1Chain()}
	mm7TaskID := strings.Repeat("e2", 32)
	mm7Chain.setView(mm7TaskID, &taskv1.V1AuditMaterialViewV1{AuditKnown: false})

	mm7Worker, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: &imgvid.MM7LoopbackClient{
			BaseURL:                        srv.URL,
			Secret:                         testMM7LoopbackSecret,
			AllowInsecurePlainHTTPForTests: true,
		},
		Registry:  registry,
		StateDir:  filepath.Join(dir, "mm7-state"),
		Operator:  "trueopen1mm7worker",
		Chain:     mm7Chain,
		RecordTTL: 10 * time.Minute,
		Now:       nowFn,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mm7Worker.tasks.putIfAbsent(diffusionTaskRecord{
		TaskID:      mm7TaskID,
		Model:       "illustrious-xl",
		RecordedAt:  curNow,
		MM7Loopback: true,
	}); err != nil {
		t.Fatal(err)
	}

	// Before RecordTTL: record stays, stage is NOT deleted yet.
	if err := mm7Worker.Step(ctx); err != nil {
		t.Fatalf("mm7 Step before TTL: %v", err)
	}
	if _, deleted := deletedIDs.Load(mm7TaskID); deleted {
		t.Fatal("stage must not be deleted before RecordTTL expires while AuditKnown == false")
	}

	// Advance past RecordTTL with AuditKnown still false: stage MUST be DELETEd and record forgotten!
	clockMu.Lock()
	curNow = curNow.Add(11 * time.Minute)
	clockMu.Unlock()
	if err := mm7Worker.Step(ctx); err != nil {
		t.Fatalf("mm7 Step after TTL: %v", err)
	}
	if _, deleted := deletedIDs.Load(mm7TaskID); !deleted {
		t.Fatal("低-7: expected unpinned worker stage DELETE after RecordTTL when AuditKnown == false")
	}
	if _, rErr := mm7Worker.tasks.get(mm7TaskID); !errors.Is(rErr, os.ErrNotExist) {
		t.Fatalf("低-7: expected diffusionTaskRecord to be forgotten after RecordTTL, got err=%v", rErr)
	}
}
