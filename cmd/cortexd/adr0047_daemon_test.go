package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/modelregistry"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func TestCortexdAuditDutyActivates60PercentWorkUnitGate(t *testing.T) {
	rt := &daemon.Runtime{}
	rt.Dependencies.Keeper = auditKeeper{}
	cfg := auditConfig(t)
	cfg.Verifier.Audit.MaxOpenPanelDuties = 10

	r, err := newAuditDuty(cfg, rt, cleanHost())
	if err != nil || r == nil {
		t.Fatalf("newAuditDuty: %v %v", r, err)
	}
	cap := rt.EnsurePanelCapacity(cfg.Verifier.Audit)
	if cap.MaxEpochVerifyCapacityUnits() != auditduty.DefaultMaxEpochVerifyCapacityUnits {
		t.Fatalf("expected default MaxEpochVerifyCapacityUnits=%d, got %d",
			auditduty.DefaultMaxEpochVerifyCapacityUnits, cap.MaxEpochVerifyCapacityUnits())
	}
	if ok, _, _, _ := cap.TryReserveWorkUnits("task-a", 2, 60_000); !ok {
		t.Fatalf("expected 60%% work units admitted")
	}
	if ok, _, _, _ := cap.TryReserveWorkUnits("task-b", 2, 1); ok {
		t.Fatalf("expected >60%% work units rejected by cortexd PanelCapacity gate")
	}
}

func TestCortexdStartupAndSelfTestRejectFP8KVCacheAndDishonestModelAlias(t *testing.T) {
	badCfg := config.Config{
		Mode:    config.ModeFake,
		ChainID: "trueopen-devnet-1",
		Store:   config.StoreConfig{Path: filepath.Join(t.TempDir(), "store")},
	}
	badCfg.ModelManagement.ModelName = "Qwen3.8-27B-FP8"
	badCfg.ModelManagement.QuantSphere = dispatch.QuantSphereW8A8G128
	badCfg.ModelManagement.KVCacheDtype = "fp8"

	if err := runDaemon(context.Background(), badCfg); !errors.Is(err, handraise.ErrImplicitOrFP8KVCacheForbidden) {
		t.Fatalf("expected runDaemon to refuse fp8 KV cache on lossless *-FP8 model, got %v", err)
	}

	aliasCfg := config.Config{
		Mode:    config.ModeFake,
		ChainID: "trueopen-devnet-1",
		Store:   config.StoreConfig{Path: filepath.Join(t.TempDir(), "store2")},
	}
	aliasCfg.ModelManagement.ModelName = "Qwen3.8-27B-FP8"
	aliasCfg.ModelManagement.BackendModelID = "qwen3.8-27b-nvfp4"
	aliasCfg.ModelManagement.KVCacheDtype = "bfloat16"
	if err := runDaemon(context.Background(), aliasCfg); !errors.Is(err, handraise.ErrDishonestModelAlias) {
		t.Fatalf("expected runDaemon to refuse dishonest *-FP8 -> nvfp4 mapping, got %v", err)
	}

	// Verify model registration self-test also rejects fp8 KV cache and dishonest aliasing.
	if _, err := cortexdSelfTest(context.Background(), modelregistry.Manifest{
		ModelID: "Qwen3.8-27B-FP8",
		Hash:    strings.Repeat("a", 64),
		Metadata: map[string]string{
			"model_name":     "Qwen3.8-27B-FP8",
			"quant_sphere":   dispatch.QuantSphereW8A8G128,
			"kv_cache_dtype": "fp8",
		},
	}); !errors.Is(err, handraise.ErrImplicitOrFP8KVCacheForbidden) {
		t.Fatalf("expected cortexdSelfTest to reject fp8 KV on lossless manifest, got %v", err)
	}
	if _, err := cortexdSelfTest(context.Background(), modelregistry.Manifest{
		ModelID: "Qwen3.8-27B-FP8",
		Hash:    strings.Repeat("b", 64),
		Metadata: map[string]string{
			"model_name":           "Qwen3.8-27B-FP8",
			"served_model_weights": "Qwen3.8-27B-NVFP4",
		},
	}); !errors.Is(err, handraise.ErrDishonestModelAlias) {
		t.Fatalf("expected cortexdSelfTest to reject dishonest NVFP4 alias, got %v", err)
	}
}

func TestHealthServerPredispatchStreamRemoved(t *testing.T) {
	nexusPriv, _ := secp256k1.GeneratePrivateKey()
	tmpDir := t.TempDir()
	cfg := config.Config{
		Mode:    config.ModeFake,
		ChainID: "trueopen-devnet-1",
		Admin:   config.AdminConfig{UDSPath: filepath.Join(tmpDir, "admin.sock")},
		ModelManagement: config.ModelManagementConfig{
			Transport: "fake",
			Endpoint:  "http://127.0.0.1:9090",
		},
		Node:      config.NodeConfig{RPCEndpoint: "http://127.0.0.1:26657"},
		Artifacts: config.ArtifactsConfig{Root: filepath.Join(tmpDir, "artifacts")},
		Signer:    config.SignerConfig{URI: "http://127.0.0.1:9099"},
		Store:     config.StoreConfig{Path: filepath.Join(tmpDir, "store")},
		LocalIdentity: config.LocalIdentityConfig{
			OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
		},
	}
	cfg.ADR0047.KVMirror.KVBytesPerToken = 256
	cfg.ADR0047.KVMirror.InFlightMaxTokens = 2048

	rt, err := buildDaemonRuntime(context.Background(), cfg)
	if err != nil {
		t.Fatalf("buildDaemonRuntime: %v", err)
	}
	defer rt.Close()

	health := newRuntimeHealth(cfg)
	mux := rt.ADR0047HTTPHandler(health.Handler())
	srv := httptest.NewServer(mux)
	defer srv.Close()

	// 1. /healthz continues working on the unified cortexd HTTP mux.
	hResp, err := http.Get(srv.URL + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("expected /healthz 200, got %d", hResp.StatusCode)
	}

	// 2. POST /v1/predispatch/stream MUST return 404 Not Found and NEVER engage AdmissionBrake
	// or reserve tokens / emit synthetic segments (C-S1 & C-F1 Option (a)).
	ticket := dispatch.PreDispatchTicket{
		ChainID:            cfg.ChainID,
		SessionID:          sha256.Sum256([]byte("cortexd-http-sess")),
		SubLeaseDigest:     sha256.Sum256([]byte("cortexd-http-sublease")),
		NexusOperator:      "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
		WorkerOperator:     cfg.LocalIdentity.OperatorAddress,
		TicketSeq:          9,
		MaxFeeMicro:        10_000,
		MaxAuditWorkTokens: 999_999_999,
		IssuedHeight:       50,
		ExpiryHeight:       150,
		InputPromptHash:    sha256.Sum256([]byte("prompt")),
	}
	if err := ticket.Sign(nexusPriv); err != nil {
		t.Fatal(err)
	}
	reqBody, _ := json.Marshal(map[string]any{
		"ticket":               ticket,
		"nexus_pubkey_hex":     hex.EncodeToString(nexusPriv.PubKey().SerializeCompressed()),
		"current_height":       100,
		"synthetic_step_count": 32,
		"finalize_eos":         true,
	})
	resp, err := http.Post(srv.URL+"/v1/predispatch/stream", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected POST /v1/predispatch/stream 404 Not Found, got %d", resp.StatusCode)
	}
	if rt.KVMirror.InFlight.AdmissionBrakeActive() || rt.SegmentRing.AdmissionBrakeActive() {
		t.Fatal("CRITICAL: /v1/predispatch/stream engaged AdmissionBrake on Worker!")
	}
	if rt.SegmentRing.Stats().UnresolvedSegments != 0 || rt.KVMirror.InFlight.Stats().ReservedOrPinnedTokens != 0 {
		t.Fatalf("expected 0 segments and 0 reserved tokens, got seg=%+v kv=%+v",
			rt.SegmentRing.Stats(), rt.KVMirror.InFlight.Stats())
	}
	if err := rt.CapabilityGate.CanHandraiseOrAccept(100, rt.ProfileSpecFor("m1", 1)); err != nil {
		t.Fatalf("expected Worker handraise gate clear after rejected /v1/predispatch/stream, got %v", err)
	}
}

func TestCortexdWiresMediaCASAndLoRAShadowIntoDiffusionWorkerAndPanelJudge(t *testing.T) {
	tmpDir := t.TempDir()
	registry := `{"format":"ivc-registry-1","env_class_id":"e","env_class":{},"models":{"m":{"calls_per_step":1,"specs":[]}},"model_ids":{}}`
	regSum := sha256.Sum256([]byte(registry))
	regPath := filepath.Join(tmpDir, "registry.json")
	if err := os.WriteFile(regPath, []byte(registry), 0o600); err != nil {
		t.Fatal(err)
	}

	casPriv, _ := secp256k1.GeneratePrivateKey()

	cfg := config.Config{
		Mode:    config.ModeFake,
		ChainID: "trueopen-devnet-1",
		Admin:   config.AdminConfig{UDSPath: filepath.Join(tmpDir, "admin.sock")},
		ModelManagement: config.ModelManagementConfig{
			Transport: "fake",
			Endpoint:  "http://127.0.0.1:9090",
			ModelName: "Wan2.2-FastWan",
		},
		Node:      config.NodeConfig{RPCEndpoint: "http://127.0.0.1:26657"},
		Artifacts: config.ArtifactsConfig{Root: filepath.Join(tmpDir, "artifacts")},
		Signer:    config.SignerConfig{URI: "http://127.0.0.1:9099"},
		Store:     config.StoreConfig{Path: filepath.Join(tmpDir, "store")},
		LocalIdentity: config.LocalIdentityConfig{
			OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
		},
		Diffusion: config.DiffusionConfig{
			ServiceURL:        "http://127.0.0.1:1",
			RegistryPath:      regPath,
			RegistrySHA256:    hex.EncodeToString(regSum[:]),
			StateDir:          filepath.Join(tmpDir, "diff-state"),
			DataListen:        "127.0.0.1:0",
			DataPublicBaseURL: "https://worker.example/ivc",
		},
	}
	cfg.Verifier.Audit.Enabled = true
	cfg.Verifier.Audit.SpoolDir = filepath.Join(tmpDir, "audit-spool")
	cfg.Verifier.Audit.Checker = config.CheckerConfig{
		Program:        "ivc",
		RegistryDir:    tmpDir,
		WorkDir:        filepath.Join(tmpDir, "judge-work"),
		RegistryFile:   regPath,
		RegistrySHA256: hex.EncodeToString(regSum[:]),
	}
	cfg.ADR0047.MediaCAS = config.ADR0047MediaCASConfig{
		RegionalCASEndpoint: "https://cas.trueopen.example",
		ServicePrivKeyHex:   hex.EncodeToString(casPriv.Serialize()),
	}

	rt, err := buildDaemonRuntime(context.Background(), cfg)
	if err != nil {
		t.Fatalf("buildDaemonRuntime: %v", err)
	}
	defer rt.Close()

	if rt.MediaCAS == nil || !rt.MediaCAS.HasEndpoints() {
		t.Fatal("expected buildDaemonRuntime to initialize active MediaCAS")
	}
	if rt.CurrentLoRAShadow() != nil {
		t.Fatal("expected fake 4096-byte default LoRAShadow simulation to be disabled (CX-F1/CX-P1)")
	}

	rt.Dependencies.Keeper = judgeKeeper{}
	dw, err := newDiffusionWorker(cfg, rt)
	if err != nil || dw == nil {
		t.Fatalf("newDiffusionWorker: %v, %v", dw, err)
	}
	judge, err := newDiffusionJudge(cfg, rt)
	if err != nil || judge == nil {
		t.Fatalf("newDiffusionJudge: %v, %v", judge, err)
	}
	panelMat, ok := judge.Material.(daemon.DiffusionPanelMaterial)
	if !ok {
		t.Fatalf("judge.Material = %T, want daemon.DiffusionPanelMaterial", judge.Material)
	}
	if panelMat.MediaCAS != rt.MediaCAS {
		t.Fatalf("DiffusionPanelMaterial did not receive rt.MediaCAS: %+v", panelMat)
	}
}
