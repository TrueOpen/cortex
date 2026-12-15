package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/casclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/lorahotswap"
	"github.com/TrueOpen/cortex/internal/openingda"
	"github.com/TrueOpen/cortex/internal/segmentring"
	"github.com/TrueOpen/cortex/internal/worker"
	"github.com/TrueOpen/wire/dispatch"
	"github.com/decred/dcrd/dcrec/secp256k1/v4"
)

func baseADR0047FakeRuntimeConfig(t *testing.T) config.Config {
	t.Helper()
	dir := t.TempDir()
	return config.Config{
		Mode:    config.ModeFake,
		ChainID: "trueopen-devnet-1",
		Admin: config.AdminConfig{
			UDSPath: filepath.Join(dir, "admin.sock"),
		},
		ModelManagement: config.ModelManagementConfig{
			Transport: "fake",
			Endpoint:  "http://127.0.0.1:9090",
		},
		Node: config.NodeConfig{
			RPCEndpoint: "http://127.0.0.1:26657",
		},
		Artifacts: config.ArtifactsConfig{
			Root: filepath.Join(dir, "artifacts"),
		},
		Signer: config.SignerConfig{
			URI: "http://127.0.0.1:9099",
		},
		Store: config.StoreConfig{
			Path: filepath.Join(dir, "store"),
		},
		LocalIdentity: config.LocalIdentityConfig{
			OperatorAddress: "trueopen15zs69gay5kn2029f4246etdw47ctrv4ns6facc",
			ServiceKeyRef:   "svc-key-1",
		},
	}
}

func TestDaemonStartupRejectsFP8KVCacheAndDishonestAliasAndEnforcesNodeCapabilityGate(t *testing.T) {
	modelID := strings.Repeat("ab", 32)

	// 1. Lossless *-FP8 / W8A8_E4M3_G128 with fp8 KV cache MUST be refused at daemon startup!
	badFP8KV := baseADR0047FakeRuntimeConfig(t)
	badFP8KV.ModelManagement.ModelName = "Qwen3.8-27B-FP8"
	badFP8KV.ModelManagement.QuantSphere = dispatch.QuantSphereW8A8G128
	badFP8KV.ModelManagement.KVCacheDtype = "fp8_e4m3"
	badFP8KV.ModelManagement.EngineLaunchArgs = []string{"--kv-cache-dtype", "fp8"}
	if _, err := BuildRuntimeWithOptions(context.Background(), badFP8KV, RuntimeOptions{}); !errors.Is(err, handraise.ErrImplicitOrFP8KVCacheForbidden) {
		t.Fatalf("expected ErrImplicitOrFP8KVCacheForbidden on fp8 KV lossless startup, got %v", err)
	}

	// 2. Lossless *-FP8 with omitted/implicit --kv-cache-dtype (auto -> fp8) MUST be refused at startup!
	badImplicitKV := baseADR0047FakeRuntimeConfig(t)
	badImplicitKV.ModelManagement.ModelName = "Qwen3.8-27B-FP8"
	badImplicitKV.ModelManagement.QuantSphere = dispatch.QuantSphereW8A8G128
	badImplicitKV.ModelManagement.EngineLaunchArgs = []string{"--max-model-len", "32768"}
	if _, err := BuildRuntimeWithOptions(context.Background(), badImplicitKV, RuntimeOptions{}); !errors.Is(err, handraise.ErrImplicitOrFP8KVCacheForbidden) {
		t.Fatalf("expected ErrImplicitOrFP8KVCacheForbidden on implicit KV lossless startup, got %v", err)
	}

	// 3. Dishonest aliasing (Qwen3.8-27B-FP8 -> nvfp4 or 9B) MUST be refused at startup!
	badNVFP4Alias := baseADR0047FakeRuntimeConfig(t)
	badNVFP4Alias.ModelManagement.ModelName = "Qwen3.8-27B-FP8"
	badNVFP4Alias.ModelManagement.BackendModelID = "Qwen3.8-27B-NVFP4"
	badNVFP4Alias.ModelManagement.KVCacheDtype = "bfloat16"
	if _, err := BuildRuntimeWithOptions(context.Background(), badNVFP4Alias, RuntimeOptions{}); !errors.Is(err, handraise.ErrDishonestModelAlias) {
		t.Fatalf("expected ErrDishonestModelAlias on *-FP8 -> NVFP4 startup, got %v", err)
	}

	// 4. Honest lossless config with explicit --kv-cache-dtype bfloat16 boots cleanly and enforces
	// pre-handraise NodeCapabilityGate (from_height, env_class_id, and AdmissionBrake).
	honestCfg := baseADR0047FakeRuntimeConfig(t)
	honestCfg.ModelManagement.ModelName = "Qwen3.8-27B-FP8"
	honestCfg.ModelManagement.BackendModelID = "/models/Qwen3.8-27B-FP8"
	honestCfg.ModelManagement.QuantSphere = dispatch.QuantSphereW8A8G128
	honestCfg.ModelManagement.KVCacheDtype = "bfloat16"
	honestCfg.ModelManagement.EngineLaunchArgs = []string{"--kv-cache-dtype", "bfloat16"}
	honestCfg.ModelManagement.EnvClassID = "sm90_h100_80gb"
	honestCfg.ModelManagement.TPSize = 2
	honestCfg.ModelManagement.FP32AllGatherReduction = true
	honestCfg.Verifier.Audit = config.AuditDutyConfig{
		Enabled:            true,
		SpoolDir:           filepath.Join(t.TempDir(), "audit_spool"),
		MaxOpenPanelDuties: 8,
	}
	honestCfg.ADR0047.Profiles = []config.ADR0047ProfileGateConfig{
		{
			ModelID:            modelID,
			ModelName:          "Qwen3.8-27B-FP8",
			ProfileVersion:     2,
			FromHeight:         500,
			QuantSphere:        dispatch.QuantSphereW8A8G128,
			Track:              "slp9",
			RequiredEnvClassID: "sm90_h100_80gb",
			RequireBF16KVCache: true,
		},
	}

	rt, err := BuildRuntimeWithOptions(context.Background(), honestCfg, RuntimeOptions{})
	if err != nil {
		t.Fatalf("honest runtime boot failed: %v", err)
	}
	defer rt.Close()

	// Verify 60% PanelCapacity work-unit gate is live with default 100,000 epoch capacity units!
	panelCap := rt.PanelCapacity()
	if panelCap == nil {
		t.Fatalf("expected non-nil PanelCapacity when verifier.audit.enabled=true")
	}
	if gotMax := panelCap.MaxEpochVerifyCapacityUnits(); gotMax != auditduty.DefaultMaxEpochVerifyCapacityUnits {
		t.Fatalf("expected MaxEpochVerifyCapacityUnits == %d, got %d", auditduty.DefaultMaxEpochVerifyCapacityUnits, gotMax)
	}
	// Reserve 40,000 units (40% <= 60%) -> admitted; reserve another 20,000 units (60% <= 60%) -> admitted;
	// reserve 1 more unit (60,001 / 100,000 = 60.001% > 60%) -> MUST be rejected even though open duties = 2 < 8!
	if ok, _, _, _ := panelCap.TryReserveWorkUnits("task-1", 2, 40_000); !ok {
		t.Fatalf("expected 40%% work units admitted")
	}
	if ok, _, _, _ := panelCap.TryReserveWorkUnits("task-2", 2, 20_000); !ok {
		t.Fatalf("expected 60%% boundary work units admitted")
	}
	if ok, _, openCount, maxCount := panelCap.TryReserveWorkUnits("task-3", 2, 1); ok {
		t.Fatalf("expected >60%% work units rejected by PanelCapacity gate (open=%d max=%d)", openCount, maxCount)
	}

	// Verify NodeCapabilityGate enforces from_height and RequiredEnvClassID before handraise!
	spec := rt.ProfileSpecFor(modelID, 2)
	if err := rt.CapabilityGate.CanHandraiseOrAccept(499, spec); !errors.Is(err, handraise.ErrProfileNotYetActiveAtHeight) {
		t.Fatalf("expected ErrProfileNotYetActiveAtHeight at height 499, got %v", err)
	}
	if err := rt.CapabilityGate.CanHandraiseOrAccept(500, spec); err != nil {
		t.Fatalf("expected profile admitted at from_height=500, got %v", err)
	}
	wrongEnvSpec := spec
	wrongEnvSpec.RequiredEnvClassID = "sm89_l40s_48gb"
	if err := rt.CapabilityGate.CanHandraiseOrAccept(500, wrongEnvSpec); !errors.Is(err, handraise.ErrEnvClassMismatch) {
		t.Fatalf("expected ErrEnvClassMismatch for mismatched env_class_id, got %v", err)
	}
}

func TestDaemonFullClosedLoopStreamAcceptKVMirrorSLPOPNGoVerifierAndOpeningDA(t *testing.T) {
	tmpDir := t.TempDir()
	spoolDir := filepath.Join(tmpDir, "nvme_spool")
	if err := os.MkdirAll(spoolDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Plant an orphaned .segenc file before daemon boot to prove startup scrubbing!
	staleSpoolFile := filepath.Join(spoolDir, "deadbeef.segenc")
	if err := os.WriteFile(staleSpoolFile, []byte("STALE_ORPHAN_CIPHERTEXT"), 0o600); err != nil {
		t.Fatal(err)
	}

	workerPriv, _ := secp256k1.GeneratePrivateKey()
	nexusPriv, _ := secp256k1.GeneratePrivateKey()

	cfg := baseADR0047FakeRuntimeConfig(t)
	cfg.ADR0047.SegmentRing = config.ADR0047SegmentRingConfig{
		MaxRAMBytes:       32 << 20,
		MaxNVMeSpoolBytes: 64 << 20,
		SpoolDir:          spoolDir,
	}
	cfg.ADR0047.KVMirror = config.ADR0047KVMirrorConfig{
		KVBytesPerToken:   256,
		InFlightMaxTokens: 4096,
	}
	partyZero := 0
	cfg.ADR0047.OpeningDA = config.ADR0047OpeningDAConfig{
		PartyIndex:        &partyZero,
		ServicePrivKeyHex: hex.EncodeToString(workerPriv.Serialize()),
	}

	rt, err := BuildRuntimeWithOptions(context.Background(), cfg, RuntimeOptions{})
	if err != nil {
		t.Fatalf("BuildRuntimeWithOptions: %v", err)
	}
	defer rt.Close()

	if _, err := os.Stat(staleSpoolFile); !os.IsNotExist(err) {
		t.Fatalf("expected orphaned .segenc file scrubbed on daemon startup, err=%v", err)
	}

	// Stand up 5 H+2 parties ({P1, P2, V1, V2, V3}) running RelayCustodyServer HTTP endpoints!
	var fivePrivs [dispatch.FivePartyCount]*secp256k1.PrivateKey
	var fivePubs [dispatch.FivePartyCount][]byte
	var custodyServers [dispatch.FivePartyCount]*openingda.RelayCustodyServer
	var partyServers [dispatch.FivePartyCount]*httptest.Server
	var proverEPs [2]string
	var panelEPs [3]string

	for i := 0; i < dispatch.FivePartyCount; i++ {
		pk, _ := secp256k1.GeneratePrivateKey()
		fivePrivs[i] = pk
		fivePubs[i] = pk.PubKey().SerializeCompressed()
		custody, err := openingda.NewRelayCustodyServer(cfg.ChainID, i, pk)
		if err != nil {
			t.Fatal(err)
		}
		custodyServers[i] = custody
		srv := httptest.NewServer(custody.Handler())
		defer srv.Close()
		partyServers[i] = srv
		if i < 2 {
			proverEPs[i] = srv.URL
		} else {
			panelEPs[i-2] = srv.URL
		}
	}

	transport := &openingda.HTTPOpeningTransport{
		SenderPrivKey:   workerPriv,
		PanelEndpoints:  panelEPs,
		ProverEndpoints: proverEPs,
	}
	rt.SetOpeningDATargets(transport, transport)

	// 1. Test PreDispatchStreamAcceptor -> DualHostKVMirror -> SegmentRingBuffer via Runtime HTTP mux!
	ticket := dispatch.PreDispatchTicket{
		ChainID:            cfg.ChainID,
		SessionID:          sha256.Sum256([]byte("session-closed-loop")),
		SubLeaseDigest:     sha256.Sum256([]byte("sublease-closed-loop")),
		NexusOperator:      "trueopen1j7r6u8nwvw93l2tc0wd75v07vu89lxyfqf8fut",
		WorkerOperator:     cfg.LocalIdentity.OperatorAddress,
		TicketSeq:          1,
		MaxFeeMicro:        50_000,
		MaxAuditWorkTokens: 512,
		IssuedHeight:       100,
		ExpiryHeight:       200,
		InputPromptHash:    sha256.Sum256([]byte("prompt-closed-loop")),
	}
	if err := ticket.Sign(nexusPriv); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	task1ID := sha256.Sum256([]byte("stream-task-non-sampled"))
	steps := make([]PreDispatchTokenStep, 6)
	for i := range steps {
		steps[i] = PreDispatchTokenStep{
			IsPrefill:   i < 2,
			TokenID:     uint32(500 + i),
			FeeMicro:    15,
			BlockHeight: 110,
			StepTime:    time.Unix(1_800_000_000, int64(i)*10_000_000),
		}
	}
	streamRes, err := rt.ExecutePreDispatchStream(
		context.Background(),
		rec,
		worker.StreamAcceptRequest{
			Ticket:             ticket,
			NexusPubCompressed: nexusPriv.PubKey().SerializeCompressed(),
			CurrentHeight:      110,
		},
		task1ID,
		steps,
		true,
	)
	if err != nil {
		t.Fatalf("ExecutePreDispatchStream: %v", err)
	}
	if rec.Header().Get(worker.HeaderStreamAccepted) != "1" {
		t.Fatalf("expected X-TrueOpen-Stream-Accepted: 1 header")
	}
	if streamRes.Accepted.AcceptLatency > 25*time.Millisecond {
		t.Fatalf("expected fast PreDispatchStreamAcceptor header flush, took %v", streamRes.Accepted.AcceptLatency)
	}
	if len(streamRes.SegmentDigests) != 2 {
		t.Fatalf("expected 2 segments (prefill [0,2) + decode EOS [2,6)), got %d", len(streamRes.SegmentDigests))
	}

	// Resolve both segments of task1 as NOT sampled at H+2 -> deterministic zeroization & release!
	for _, segDig := range streamRes.SegmentDigests {
		if _, err := rt.HandleHPlus2SegmentVRFOutcome(context.Background(), HPlus2SegmentVRFOutcome{
			TaskID:        task1ID,
			StreamID:      streamRes.Accepted.StreamID,
			SegmentDigest: segDig,
			DrawHeight:    112,
			Sampled:       false,
		}); err != nil {
			t.Fatalf("HandleHPlus2SegmentVRFOutcome(not sampled): %v", err)
		}
	}
	if rt.KVMirror.InFlight.Stats().ResidentLiveTokens != 0 {
		t.Fatalf("expected all non-sampled InFlightKVRing tokens released & zeroized, got %+v", rt.KVMirror.InFlight.Stats())
	}

	// 2. Commit a full 64-layer SLPOPN\x02\n segment into rt.SegmentRing, trigger H+2 SAMPLED VRF draw,
	// distribute KC_tag envelope to {P1,P2,V1,V2,V3} collecting >=2/3 OpeningDAReceipt, pull chunks from
	// RelayCustodyServer as Backup Prover P2, and adjudicate via compiled go_verifier --check-opening-only!
	fix, err := segmentring.BuildSynthetic64LayerSLPOPNFixture(filepath.Join(tmpDir, "slp9_fix"), 64, segmentring.QuantSphereW8A8G128)
	if err != nil {
		t.Fatalf("BuildSynthetic64LayerSLPOPNFixture: %v", err)
	}
	sampledSegDigest, err := rt.SegmentRing.CommitSegment(fix.Opening, 300)
	if err != nil {
		t.Fatalf("CommitSegment(64-layer): %v", err)
	}

	// Authorize the H+2 VRF-drawn 5-party set + Worker pubkey on each party's RelayCustodyServer.
	for i := 0; i < dispatch.FivePartyCount; i++ {
		custodyServers[i].AuthorizeSegmentPeers(
			fix.Opening.Header.TaskID,
			sampledSegDigest,
			fivePubs,
			workerPriv.PubKey().SerializeCompressed(),
		)
	}
	distOut, err := rt.HandleHPlus2SegmentVRFOutcome(context.Background(), HPlus2SegmentVRFOutcome{
		TaskID:        fix.Opening.Header.TaskID,
		SegmentDigest: sampledSegDigest,
		DrawHeight:    302,
		Sampled:       true,
		FivePartyPubs: fivePubs,
		WorkerPubKey:  workerPriv.PubKey().SerializeCompressed(),
	})
	if err != nil {
		t.Fatalf("HandleHPlus2SegmentVRFOutcome(sampled): %v", err)
	}
	panelPubs := openingda.ExtractPanelPubKeys(fivePubs)
	if err := distOut.DAReceipt.VerifyQuorum(panelPubs); err != nil {
		t.Fatalf("OpeningDAReceipt VerifyQuorum failed: %v", err)
	}
	if exists, _ := rt.SegmentRing.HasSegment(sampledSegDigest); exists {
		t.Fatalf("sampled segment must be released & zeroized from Worker SegmentRing after >=2/3 OpeningDAReceipt")
	}

	// Backup Prover P2 pulls ranged chunks from Panel relay peers {V1, V2, V3} and decrypts SLPOPN\x02\n!
	// Authorize P2 on V1..V3 first:
	_, recoveredSLPOPN, p2Ack, err := openingda.PullEnvelopeFromRelayPeers(
		context.Background(),
		http.DefaultClient,
		panelEPs[:],
		cfg.ChainID,
		fix.Opening.Header.TaskID,
		sampledSegDigest,
		dispatch.PartyIndexBackupProv,
		fivePrivs[dispatch.PartyIndexBackupProv],
		16*1024, // 16 KiB chunks to exercise multi-chunk ranged pulls
	)
	if err != nil {
		t.Fatalf("PullEnvelopeFromRelayPeers by P2: %v", err)
	}
	if err := p2Ack.Verify(fivePubs[dispatch.PartyIndexBackupProv]); err != nil {
		t.Fatalf("P2 ProverCustodyAck verify: %v", err)
	}
	recoveredPath := filepath.Join(tmpDir, "relay_recovered.slpopn")
	if err := os.WriteFile(recoveredPath, recoveredSLPOPN, 0o644); err != nil {
		t.Fatal(err)
	}

	// Adjudicate the relay-pulled SLPOPN\x02\n directly with bls12_compute_1208/go_verifier --check-opening-only!
	// The go_verifier lives in the separate bls12_compute repository, which CI does not
	// check out. TRUEOPEN_GO_VERIFIER_DIR names a checkout; without one the closed loop
	// above has been checked in full and only this cross-repo adjudication is left out.
	goVerifierDir := os.Getenv("TRUEOPEN_GO_VERIFIER_DIR")
	if goVerifierDir == "" {
		t.Log("TRUEOPEN_GO_VERIFIER_DIR not set: cross-repo go_verifier adjudication skipped")
		return
	}
	goVerifierDir = filepath.Clean(goVerifierDir)
	verifierBin := filepath.Join(tmpDir, "go_verifier_daemon_test")
	buildCmd := exec.Command("go", "build", "-C", goVerifierDir, "-mod=readonly", "-o", verifierBin, "./cmd/go_verifier")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("build go_verifier: %v\n%s", err, string(out))
	}
	verifyCmd := exec.Command(
		verifierBin,
		"--check-opening-only",
		"--registration", fix.RegDir,
		"--commit", fix.CommitPath,
		"--opening", recoveredPath,
		"--require-eos",
	)
	out, err := verifyCmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "status=OPENING_VALID") {
		t.Fatalf("expected go_verifier exit 0 OPENING_VALID on daemon->OpeningDA->relay SLPOPN, err=%v out=%s", err, string(out))
	}
	_ = chainclient.KeeperEvent{}
}

func TestDaemonPrivateMultimodalMediaCASTVP1AndCleanBaseWeightShadowZeroULP(t *testing.T) {
	workerPriv, _ := secp256k1.GeneratePrivateKey()
	taskID := sha256.Sum256([]byte("daemon-multimodal-voice-lora-task"))

	voiceKey := sha256.Sum256([]byte("daemon-voice-key"))
	voicePlain := []byte("BIOMETRIC_VOICE_PROMPT_2048D_EMBEDDING_NEVER_TOUCHES_DISK")
	voiceTVP1, voicePlainSHA, err := casclient.SealPrivateCASBlobWithAlg(dispatch.TVP1AlgChaCha20Poly1305, voiceKey, casclient.KindVoice, voicePlain)
	if err != nil {
		t.Fatal(err)
	}

	// Build a 64-byte FP32 clean base weight layer and a private LoRA delta sealed with AES-256-GCM (TVP1 alg=2).
	baseWeights := make([]byte, 64)
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(baseWeights[i*4:], 0x3f800000) // 1.0f
	}
	goldenBaseDigest := sha256.Sum256(baseWeights)

	loraDeltaBytes := make([]byte, 64)
	for i := 0; i < 16; i++ {
		binary.LittleEndian.PutUint32(loraDeltaBytes[i*4:], 0x3e800000) // 0.25f
	}
	loraKey := sha256.Sum256([]byte("daemon-lora-key"))
	loraTVP1, loraPlainSHA, err := casclient.SealPrivateCASBlobWithAlg(dispatch.TVP1AlgAES256GCM, loraKey, casclient.KindLoRA, loraDeltaBytes)
	if err != nil {
		t.Fatal(err)
	}

	acl := casclient.TaskAccessACL{
		ChainID:            "trueopen-devnet-1",
		TaskID:             taskID,
		WinnerWorkerPubKey: workerPriv.PubKey().SerializeCompressed(),
	}
	casSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/cas/voice/" + hex.EncodeToString(voicePlainSHA[:]):
			if err := casclient.VerifyMediaCASReadRequest(r, casclient.KindVoice, voicePlainSHA, acl, 5*time.Minute, time.Now()); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			_, _ = w.Write(voiceTVP1)
		case "/v1/cas/lora/" + hex.EncodeToString(loraPlainSHA[:]):
			if err := casclient.VerifyMediaCASReadRequest(r, casclient.KindLoRA, loraPlainSHA, acl, 5*time.Minute, time.Now()); err != nil {
				http.Error(w, err.Error(), http.StatusForbidden)
				return
			}
			_, _ = w.Write(loraTVP1)
		default:
			http.NotFound(w, r)
		}
	}))
	defer casSrv.Close()

	cfg := baseADR0047FakeRuntimeConfig(t)
	cfg.ADR0047.MediaCAS = config.ADR0047MediaCASConfig{
		RegionalCASEndpoint: casSrv.URL,
	}
	rt, err := BuildRuntimeWithOptions(context.Background(), cfg, RuntimeOptions{})
	if err != nil {
		t.Fatalf("BuildRuntimeWithOptions: %v", err)
	}
	defer rt.Close()

	shadow, err := rt.RegisterCleanBaseWeights("flux-1-dev-fp8", map[string]lorahotswap.BaseLayerTensor{
		"transformer.single_blocks.0.attn.to_q": {
			Dtype:         lorahotswap.DtypeFP32,
			ActiveWeights: baseWeights,
		},
	})
	if err != nil {
		t.Fatalf("RegisterCleanBaseWeights: %v", err)
	}

	var sawVoiceMatch bool
	var sawMergedWeights bool
	err = rt.ExecutePrivateMultimodalTask(
		context.Background(),
		PrivateMultimodalTaskRequest{
			Credential: casclient.AuthCredential{
				Role:          casclient.RoleWinnerWorker,
				ChainID:       cfg.ChainID,
				TaskID:        taskID,
				SignerPrivKey: workerPriv,
			},
			HasVoicePrompt:    true,
			VoicePromptSHA256: voicePlainSHA,
			VoiceCASKey:       voiceKey,
			HasPrivateLoRA:    true,
			LoRAAdapterID:     "tenant-private-lora-01",
			LoRAPlainSHA256:   loraPlainSHA,
			LoRACASKey:        loraKey,
			ParseLoRADeltas: func(loraPlain []byte) ([]lorahotswap.LoRALayerDelta, error) {
				cp := append([]byte(nil), loraPlain...)
				return []lorahotswap.LoRALayerDelta{
					{
						LayerName:  "transformer.single_blocks.0.attn.to_q",
						Scale:      1.0,
						DeltaBytes: cp,
					},
				}, nil
			},
		},
		func(_ context.Context, voiceView []byte) error {
			sawVoiceMatch = bytes.Equal(voiceView, voicePlain)
			// Active weights must currently carry merged LoRA weights (1.25f != 1.0f)!
			sawMergedWeights = sha256.Sum256(baseWeights) != goldenBaseDigest && shadow.Stats().State == lorahotswap.StateLoRAMounted
			return nil
		},
	)
	if err != nil {
		t.Fatalf("ExecutePrivateMultimodalTask: %v", err)
	}
	if !sawVoiceMatch || !sawMergedWeights {
		t.Fatalf("expected decrypted voice_prompt and mounted LoRA during task execution (voice=%v lora=%v)", sawVoiceMatch, sawMergedWeights)
	}
	// After completion: 0 active secrets in RAM AND 0-ulp exact base weight restoration!
	if rt.MediaCAS.ActiveVoicePromptCount() != 0 || rt.MediaCAS.ActivePrivateLoRACount() != 0 {
		t.Fatalf("expected 0 active MediaCAS secrets after completion")
	}
	if sha256.Sum256(baseWeights) != goldenBaseDigest || shadow.Stats().State != lorahotswap.StateCleanReady {
		t.Fatalf("expected 0-ulp clean base weight restoration after task completion")
	}
}
