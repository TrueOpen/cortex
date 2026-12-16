package daemon

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	"github.com/TrueOpen/cortex/internal/v1verify"
	"github.com/TrueOpen/cortex/internal/worker"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// tamperP1OutputBatchLocalizedPatch decodes an `IVCB` multi-image batch (or single PNG),
// injects a localized `patchSize x patchSize` `+20 LSB` RGB square into image 0 (leaving
// global cRMSE small while tripping `tau_px_linf_hard = 2.0` and `tau_px_outlier_frac_hard = 0.0001`,
// `中-6`), and re-encodes the container cleanly so Merkle/CheckMaterial passes and the cheat
// reaches `EmbeddedP1Verifier` (`SingleFlight`, `H-7`).
func tamperP1OutputBatchLocalizedPatch(t *testing.T, rawOut []byte, patchSize int) []byte {
	t.Helper()
	tamperSinglePNG := func(pngBytes []byte) []byte {
		img, err := png.Decode(bytes.NewReader(pngBytes))
		if err != nil {
			t.Fatalf("png.Decode output: %v", err)
		}
		b := img.Bounds()
		out := image.NewNRGBA(b)
		for y := b.Min.Y; y < b.Max.Y; y++ {
			for x := b.Min.X; x < b.Max.X; x++ {
				r16, g16, bl16, _ := img.At(x, y).RGBA()
				r8 := uint8(r16 >> 8)
				g8 := uint8(g16 >> 8)
				b8 := uint8(bl16 >> 8)
				if (x-b.Min.X) < patchSize && (y-b.Min.Y) < patchSize {
					if r8 <= 230 {
						r8 += 20
					} else {
						r8 -= 20
					}
					if g8 <= 230 {
						g8 += 20
					} else {
						g8 -= 20
					}
					if b8 <= 230 {
						b8 += 20
					} else {
						b8 -= 20
					}
				}
				out.SetNRGBA(x, y, color.NRGBA{R: r8, G: g8, B: b8, A: 255})
			}
		}
		var buf bytes.Buffer
		enc := png.Encoder{CompressionLevel: png.DefaultCompression}
		if err := enc.Encode(&buf, out); err != nil {
			t.Fatalf("png.Encode tampered output: %v", err)
		}
		return buf.Bytes()
	}

	if len(rawOut) >= 8 && string(rawOut[:4]) == "IVCB" {
		count := binary.BigEndian.Uint32(rawOut[4:8])
		off := 8
		parts := make([][]byte, 0, count)
		for i := uint32(0); i < count; i++ {
			if off+4 > len(rawOut) {
				t.Fatalf("truncated IVCB header at %d", i)
			}
			sz := int(binary.BigEndian.Uint32(rawOut[off : off+4]))
			off += 4
			if off+sz > len(rawOut) {
				t.Fatalf("truncated IVCB item %d", i)
			}
			item := append([]byte(nil), rawOut[off:off+sz]...)
			off += sz
			if i == 0 {
				item = tamperSinglePNG(item)
			}
			parts = append(parts, item)
		}
		var rebuilt []byte
		rebuilt = append(rebuilt, "IVCB"...)
		rebuilt = binary.BigEndian.AppendUint32(rebuilt, count)
		for _, p := range parts {
			rebuilt = binary.BigEndian.AppendUint32(rebuilt, uint32(len(p)))
			rebuilt = append(rebuilt, p...)
		}
		return rebuilt
	}
	return tamperSinglePNG(rawOut)
}

// TestR6RealDeploymentP1CortexToCLIStreamToEmbeddedVerifierE2E verifies F-2 (S-2, S-3, H-3)
// and F-3 (H-2, H-5, H-7) + 中-6 end-to-end against a real (or containerized) P1 image_worker
// fronted by TLS 1.3 mTLS (`stunnel`) and shared UDS (`/run/trueopen-ivc-verifier/image.sock`):
//  1. Loads the REAL launch YAML files (`worker-01.yaml`, `ref-verifier-01..03.yaml`) through
//     `config.LoadFileWithOverrides` (`yaml.Decoder.KnownFields(true)` + `Config.Validate()`);
//  2. Wires `DiffusionWorker` strictly over TLS 1.3 mTLS (`AllowInsecurePlainHTTPForTests=false`,
//     client cert + CA + SPKI SHA-256 pin) -> `Probe` -> `CheckInput` -> `GenerateDiffusion`
//     (0-LoRA `n=1` and 2-LoRA `n=2` 63-bit seed) -> `PinMM7Stage` -> `auditMaterialSource.Bundle`
//     -> `auditmaterial.Pack` + `Seal("trueopen-testnet-1", ...)` -> `v1verify.CheckMaterial`;
//  3. Runs 3 Reference Verifier seats (`ref-verifier-01..03`) CONCURRENTLY, each writing into its
//     own `0700` host directory (unmounted from any container!) and invoking `python -m ivc_audio.mm7_v1_cli`,
//     which streams `b"P1VSTRM1"` binary frames over the `0660` UDS to `EmbeddedP1Verifier`:
//       - Honest 0-LoRA & 2-LoRA orders: 3/3 seats vote `[0, 0]` (`StepSlotPass`);
//       - Localized `24x24` `+20 LSB` tampered PNG (`中-6`, `H-7`): 3/3 concurrent seats vote
//         `[1000000, 1000000]` (`StepSlotReject`), 0 `VERIFIER_FAIL`!
//  4. Calls `DestroyMM7Stage` over mTLS and asserts `PendingMM7Deletes()` is empty.
func TestR6RealDeploymentP1CortexToCLIStreamToEmbeddedVerifierE2E(t *testing.T) {
	if os.Getenv("P1_R6_REAL_DEPLOY_E2E") != "1" {
		t.Skip("set P1_R6_REAL_DEPLOY_E2E=1 to run real deployment mTLS + UDS P1VSTRM1 E2E test")
	}

	ctx := context.Background()
	launchDir := strings.TrimSpace(os.Getenv("P1_LAUNCH_DIR"))
	if launchDir == "" {
		t.Fatal("P1_LAUNCH_DIR is required")
	}
	yamlDir := filepath.Join(launchDir, "cortexd-1worker-3ref.example")
	regDir := strings.TrimSpace(os.Getenv("P1_REG_DIR"))
	regPath := filepath.Join(regDir, "registry.json")
	rawReg, err := os.ReadFile(regPath)
	if err != nil {
		t.Fatalf("read registry.json: %v", err)
	}
	regSum := sha256.Sum256(rawReg)
	regSHA := hex.EncodeToString(regSum[:])

	// 1. Load ALL 4 actual launch YAMLs via config.LoadFileWithOverrides (KnownFields(true) + Validate)!
	workerCfg, err := config.LoadFileWithOverrides(filepath.Join(yamlDir, "worker-01.yaml"), nil)
	if err != nil {
		t.Fatalf("LoadFileWithOverrides(worker-01.yaml): %v", err)
	}
	if !workerCfg.DiffusionOnly() || !workerCfg.Diffusion.MM7Loopback {
		t.Fatalf("expected worker-01.yaml DiffusionOnly() && MM7Loopback, got %+v", workerCfg.Diffusion)
	}
	var refCfgs [3]config.Config
	for i := range 3 {
		name := fmt.Sprintf("ref-verifier-0%d.yaml", i+1)
		rc, rErr := config.LoadFileWithOverrides(filepath.Join(yamlDir, name), nil)
		if rErr != nil {
			t.Fatalf("LoadFileWithOverrides(%s): %v", name, rErr)
		}
		if !rc.AuditOnly() || !rc.V1Verify.Enabled || !rc.V1Verify.Reference {
			t.Fatalf("expected %s AuditOnly() && V1Verify.Reference, got %+v", name, rc.V1Verify)
		}
		refCfgs[i] = rc
	}

	serviceURL := strings.TrimSpace(os.Getenv("P1_MTLS_URL"))
	if serviceURL == "" {
		serviceURL = workerCfg.Diffusion.ServiceURL
	}
	secretBytes, err := os.ReadFile(strings.TrimSpace(os.Getenv("P1_LOOPBACK_SECRET_FILE")))
	if err != nil {
		t.Fatalf("read loopback secret file: %v", err)
	}
	bearerBytes, err := os.ReadFile(strings.TrimSpace(os.Getenv("P1_BEARER_TOKEN_FILE")))
	if err != nil {
		t.Fatalf("read bearer token file: %v", err)
	}
	spkiBytes, err := os.ReadFile(strings.TrimSpace(os.Getenv("P1_MTLS_SPKI_FILE")))
	if err != nil {
		t.Fatalf("read mTLS SPKI sha256 file: %v", err)
	}
	mtlsDir := strings.TrimSpace(os.Getenv("P1_MTLS_DIR"))
	loraCatalogPath := strings.TrimSpace(os.Getenv("P1_LORA_CATALOG"))
	ivcPy := strings.TrimSpace(os.Getenv("P1_IVC_PYTHON"))
	ivcRepoRoot := strings.TrimSpace(os.Getenv("P1_IVC_REPO_ROOT"))
	verifierUDS := strings.TrimSpace(os.Getenv("P1_VERIFIER_UDS"))
	verifierTokenFile := strings.TrimSpace(os.Getenv("P1_VERIFIER_TOKEN_FILE"))
	chainRESTURL := strings.TrimSpace(os.Getenv("P1_CHAIN_REST_URL"))
	chainModelIDHex := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(os.Getenv("P1_CHAIN_MODEL_ID"))), "0x")
	allowTestBackend := os.Getenv("P1_ALLOW_TEST_BACKEND") == "1"

	registry, err := LoadDiffusionRegistry(regPath, regSHA)
	if err != nil {
		t.Fatalf("LoadDiffusionRegistry: %v", err)
	}
	entry := registry.Models["illustrious-xl"]
	regHash, err := imgvid.ModelID(registry.EnvClassID, entry)
	if err != nil {
		t.Fatalf("imgvid.ModelID: %v", err)
	}
	loraCatalog, err := imgvid.LoadMM7LoraCatalog(loraCatalogPath)
	if err != nil {
		t.Fatalf("LoadMM7LoraCatalog: %v", err)
	}

	// 2. Wire DiffusionWorker strictly over TLS 1.3 mTLS with SPKI pin (NO plain HTTP fallback!)
	mtlsClient := &imgvid.MM7LoopbackClient{
		BaseURL:     serviceURL,
		Secret:      strings.TrimSpace(string(secretBytes)),
		BearerToken: strings.TrimSpace(string(bearerBytes)),
		LoraCatalog: loraCatalog,
		MTLS: &imgvid.MM7MTLSConfig{
			CAFile:         filepath.Join(mtlsDir, "ca-bundle.pem"),
			PubkeyHash:     strings.TrimSpace(string(spkiBytes)),
			ClientCertFile: filepath.Join(mtlsDir, "cortex-loopback-client.crt"),
			ClientKeyFile:  filepath.Join(mtlsDir, "cortex-loopback-client.key"),
			ServerName:     workerCfg.Diffusion.MM7MTLSServerName,
		},
		MaxOpeningBytes:                workerCfg.Diffusion.MM7MaxOpeningBytes,
		MaxStageBundleBytes:            workerCfg.Diffusion.MM7MaxStageBundleBytes,
		AllowTestRecomputeBackend:      allowTestBackend,
		AllowInsecurePlainHTTPForTests: false,
	}

	rootWork := t.TempDir()
	if err := os.Chmod(rootWork, 0o700); err != nil {
		t.Fatalf("chmod 0700 rootWork: %v", err)
	}
	chain := newMM7FakeV1Chain()
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: mtlsClient,
		Registry:    registry,
		StateDir:    filepath.Join(rootWork, "worker-01-state"),
		Operator:    workerCfg.LocalIdentity.OperatorAddress,
		Chain:       chain,
	})
	if err != nil {
		t.Fatalf("NewDiffusionWorker: %v", err)
	}
	if err := dw.Probe(ctx); err != nil {
		t.Fatalf("mTLS Probe (%s): %v", serviceURL, err)
	}

	// 3. Configure 3 isolated Reference Verifier seats (each with a strict 0700 host directory!)
	modelIDBytes, err := hex.DecodeString(chainModelIDHex)
	if err != nil || len(modelIDBytes) != 32 {
		t.Fatalf("invalid 32-byte P1_CHAIN_MODEL_ID %q: %v", chainModelIDHex, err)
	}
	var snap chainclient.CurrentModelProfileSnapshot
	snap.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
	snap.Profile.TaskTypes = []string{"IMAGE_GENERATION"}
	snap.Profile.VerificationProfile.EvidenceSchema.SchemaVersion = 1
	snap.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
		EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
		CommitmentSchemaVersion: 3,
		MaxEncodedSizeBytes:     chainclient.NewUint64String(uint64(workerCfg.Diffusion.MM7MaxOpeningBytes)),
		RegistrationHash:        regHash,
	}}
	profiles := mm7StaticProfileReader{
		profiles: map[string]chainclient.CurrentModelProfileSnapshot{
			chainModelIDHex: snap,
		},
	}

	var workUnitsMu sync.RWMutex
	workUnitsByTask := map[[32]byte]uint64{}

	type refSeat struct {
		name     string
		operator string
		computer v1verify.StepComputer
		matDir   string
	}
	// Export verifier CLI environment variables directly so unmodified production imgvid.runProcess inherits them!
	t.Setenv("PYTHONPATH", ivcRepoRoot)
	t.Setenv("TRUEOPEN_IVC_VERIFIER_UDS", verifierUDS)
	t.Setenv("TRUEOPEN_IVC_VERIFIER_TOKEN_FILE", verifierTokenFile)
	t.Setenv("TRUEOPEN_IVC_CHAIN_REST_URL", chainRESTURL)
	t.Setenv("TRUEOPEN_IVC_CHAIN_MODEL_ID", "0x"+chainModelIDHex)

	seats := make([]refSeat, 3)
	for i := range 3 {
		seatRoot := filepath.Join(rootWork, fmt.Sprintf("ref-seat-0%d", i+1))
		workDir := filepath.Join(seatRoot, "checker-work")
		matDir := filepath.Join(seatRoot, "v1-material")
		if err := os.MkdirAll(workDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(matDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(seatRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		chk := imgvid.NewChecker(ivcPy, refCfgs[i].Verifier.Audit.Checker.Args, regDir, workDir)
		chk.RegistrySHA256 = regSHA
		pStore := DiffusionPanelStore{Dir: matDir}
		seats[i] = refSeat{
			name:     fmt.Sprintf("ref-verifier-0%d", i+1),
			operator: refCfgs[i].LocalIdentity.OperatorAddress,
			matDir:   matDir,
			computer: v1verify.StepComputer{
				Decide: func(dctx context.Context, pt imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
					return imgvid.Decide(dctx, pt, registry, m, pStore, chk)
				},
				Profiles: profiles,
				Extra:    WrapWithLocalLoraMaterial(nil, "", loraCatalog),
				WorkUnits: func(_ context.Context, id [32]byte) (uint64, error) {
					workUnitsMu.RLock()
					defer workUnitsMu.RUnlock()
					w, ok := workUnitsByTask[id]
					if !ok {
						return 0, fmt.Errorf("missing work units for %x", id)
					}
					return w, nil
				},
			},
		}
	}

	shas := loraCatalog.SHA256sForModel("illustrious-xl")
	if len(shas) < 2 {
		t.Fatalf("expected >= 2 whitelisted LoRAs in catalog, got %v", shas)
	}
	stepSeed := sha256.Sum256([]byte("trueopen-testnet-1-r6-real-deploy-step-seed"))

	type orderCase struct {
		Name       string `json:"name"`
		TaskIDHex  string `json:"task_id"`
		WorkUnits  uint64 `json:"work_units"`
		OrderInput []byte `json:"-"`
	}
	orders := []orderCase{
		{
			Name:      "txt2img_1024x1024_24s_0lora_n1",
			TaskIDHex: hex.EncodeToString( bytes.Repeat([]byte{0xa1}, 32) ),
			WorkUnits: 750,
			OrderInput: []byte(
				`{"prompt":"1girl, solo, silver hair, starry night sky, masterpiece, best quality","negative_prompt":null,"seed":"144115188075855873","guidance_milli":7000,"reference_images":[],"loras":[]}`,
			),
		},
		{
			Name:      "txt2img_1024x1024_24s_2lora_n2_63bitseed",
			TaskIDHex: hex.EncodeToString( bytes.Repeat([]byte{0xb2}, 32) ),
			WorkUnits: 1500,
			OrderInput: []byte(fmt.Sprintf(
				`{"prompt":"2girls, cafe, warm lighting, anime style, detailed background","negative_prompt":"lowres, blurry","seed":"2305843009213693953","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":%q,"scale_milli":850},{"sha256":%q,"scale_milli":1000}]}`,
				shas[0], shas[1],
			)),
		},
	}
	if os.Getenv("P1_FAST_SMOKE_ONLY") == "1" {
		orders = orders[:1]
	}

	type seatReport struct {
		Seat           string   `json:"seat"`
		Operator       string   `json:"operator"`
		PrimaryMetrics []uint32 `json:"primary_metrics"`
	}
	type caseReport struct {
		Name              string       `json:"name"`
		TaskID            string       `json:"task_id"`
		WorkUnits         uint64       `json:"work_units"`
		AnchorRoot        string       `json:"anchor_root"`
		OpeningSizeBytes  uint64       `json:"opening_size_bytes"`
		OutputSizeBytes   int          `json:"output_size_bytes"`
		Honest3Seats      []seatReport `json:"honest_3seats"`
		TamperedPatch3    []seatReport `json:"tampered_localized_patch_3seats,omitempty"`
		StageDestroyedOK  bool         `json:"stage_destroyed_ok"`
	}
	var reports []caseReport

	run3SeatsConcurrent := func(taskID [32]byte, facts v1verify.Facts, view *taskv1.V1AuditMaterialViewV1, envelope []byte, key auditmaterial.Key, lock *taskv1.MaterialLockState) []seatReport {
		results := make([]seatReport, 3)
		errs := make([]error, 3)
		var wg sync.WaitGroup
		for i := range 3 {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				checked, cErr := v1verify.CheckMaterial("trueopen-testnet-1", taskID, lock, facts, v1verify.Download{
					Envelope: envelope,
					Key:      key,
				}, 1<<28)
				if cErr != nil {
					errs[idx] = fmt.Errorf("seat %d CheckMaterial: %w", idx, cErr)
					return
				}
				defer checked.Zero()
				vCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
				defer cancel()
				sample, sErr := seats[idx].computer.Compute(vCtx, v1verify.ComputeInput{
					ChainID:  "trueopen-testnet-1",
					TaskID:   taskID,
					Verifier: seats[idx].operator,
					Facts:    facts,
					View:     view,
					Bundle:   checked,
				})
				if sErr != nil {
					errs[idx] = fmt.Errorf("seat %d Compute: %w", idx, sErr)
					return
				}
				results[idx] = seatReport{
					Seat:           seats[idx].name,
					Operator:       seats[idx].operator,
					PrimaryMetrics: append([]uint32(nil), sample.PrimaryMetrics...),
				}
			}(i)
		}
		wg.Wait()
		for i, e := range errs {
			if e != nil {
				t.Fatalf("seat %d error: %v", i+1, e)
			}
		}
		return results
	}

	for idx, oc := range orders {
		var taskID [32]byte
		rawID, _ := hex.DecodeString(oc.TaskIDHex)
		copy(taskID[:], rawID)
		workUnitsMu.Lock()
		workUnitsByTask[taskID] = oc.WorkUnits
		workUnitsMu.Unlock()

		if err := dw.CheckInput(ctx, regHash, oc.WorkUnits, 5, oc.TaskIDHex, oc.OrderInput); err != nil {
			t.Fatalf("%s CheckInput: %v", oc.Name, err)
		}
		genCtx, cancelGen := context.WithTimeout(ctx, 240*time.Second)
		delivery, err := dw.Generator(regHash).GenerateDiffusion(genCtx, worker.DiffusionTask{
			TaskID:    oc.TaskIDHex,
			SessionID: strings.Repeat("55", 32),
			Input:     oc.OrderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: oc.WorkUnits},
			},
		})
		cancelGen()
		if err != nil {
			t.Fatalf("%s GenerateDiffusion over mTLS: %v", oc.Name, err)
		}
		if err := dw.PinMM7Stage(ctx, oc.TaskIDHex); err != nil {
			t.Fatalf("%s PinMM7Stage over mTLS: %v", oc.Name, err)
		}

		st, err := store.Open(ctx, filepath.Join(rootWork, fmt.Sprintf("store-%d", idx)))
		if err != nil {
			t.Fatal(err)
		}
		ev, err := evidence.NewStore(filepath.Join(rootWork, fmt.Sprintf("artifacts-%d", idx)), &evidence.LayoutStoreIndex{Store: st})
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		taskHash := layout.StoredHash(codec.HashBytes([]byte("r6-task-hash-" + oc.TaskIDHex)))
		if err := layout.InferAssignmentBatch(ctx, st, taskHash,
			layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(oc.OrderInput)), BuilderOperatorAddress: "trueopen1fp8g9k64a7wd78yey2sgyaq9j0gtaqhj6hwx4w"},
			layout.InferRecord{TaskID: oc.TaskIDHex, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(delivery.File))},
		); err != nil {
			st.Close()
			t.Fatal(err)
		}

		src := auditMaterialSource{evidence: ev, store: st, diffusion: dw}
		bundle, err := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
		if err != nil {
			st.Close()
			t.Fatalf("%s auditMaterialSource.Bundle: %v", oc.Name, err)
		}
		openBytes, _ := bundle.Get(AuditMaterialOpeningName)
		openCopy := append([]byte(nil), openBytes...)

		packed, err := auditmaterial.Pack(bundle)
		bundle.Zero()
		if err != nil {
			st.Close()
			t.Fatalf("%s auditmaterial.Pack: %v", oc.Name, err)
		}
		key, err := auditmaterial.NewKey()
		if err != nil {
			st.Close()
			t.Fatal(err)
		}
		envelope, err := auditmaterial.Seal("trueopen-testnet-1", taskID, key, packed)
		auditmaterial.ZeroBytes(packed)
		if err != nil {
			key.Zero()
			st.Close()
			t.Fatalf("%s auditmaterial.Seal: %v", oc.Name, err)
		}
		src.OnMaterialSealed(ctx, auditmat.TaskRef{TaskID: taskID})

		envHash := sha256.Sum256(envelope)
		fp := auditmaterial.Fingerprint("trueopen-testnet-1", taskID, key)
		inHash := sha256.Sum256(oc.OrderInput)
		outHash := sha256.Sum256(delivery.File)
		lock := &taskv1.MaterialLockState{
			SizeBytes:      uint64(len(envelope)),
			BundleHash:     envHash[:],
			KeyFingerprint: fp[:],
		}
		facts := v1verify.Facts{
			TaskType:          sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
			AcceptedTaskHash:  taskHash[:],
			AcceptedInputHash: inHash[:],
			ModelID:           modelIDBytes,
			ProfileVersion:    1,
			Receipt: &taskv1.InferReceiptState{
				WinnerWorker:           workerCfg.LocalIdentity.OperatorAddress,
				OutputHash:             outHash[:],
				OutputSizeBytes:        uint64(len(delivery.File)),
				GeneratedTokenCount:    oc.WorkUnits,
				GenerationParamsDigest: bytes.Repeat([]byte{0x44}, 32),
				RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
					EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
					EvidenceHashOrRoot: delivery.AnchorRoot[:],
					EncodedSizeBytes:   delivery.OpeningSizeBytes,
				}},
			},
		}
		view := &taskv1.V1AuditMaterialViewV1{
			TaskId:       taskID[:],
			AuditKnown:   true,
			Sampled:      true,
			DrawHeight:   105,
			AnchorHeight: 100,
			Worker:       workerCfg.LocalIdentity.OperatorAddress,
			Panel: &taskv1.V1PanelAssignmentState{
				StepSeed: stepSeed[:],
				Judge: &taskv1.V1JudgeSnapshotV1{
					StepPassMaxFp_1E6:       []uint32{500_000, 500_000},
					StepHardRejectMinFp_1E6: []uint32{1_000_000, 1_000_000},
				},
			},
		}

		// 3a. Honest 3-seat concurrent verification via P1VSTRM1 over UDS!
		honestSeats := run3SeatsConcurrent(taskID, facts, view, envelope, key, lock)
		for _, sr := range honestSeats {
			if len(sr.PrimaryMetrics) != 2 || sr.PrimaryMetrics[0] != v1verify.StepSlotPass || sr.PrimaryMetrics[1] != v1verify.StepSlotPass {
				t.Fatalf("%s expected 3/3 StepSlotPass [0, 0], got %+v", oc.Name, honestSeats)
			}
		}
		key.Zero()

		// 3b. On the first order, run a 3-seat concurrent localized 24x24 patch cheat test (中-6 + H-7 SingleFlight FAIL sharing)!
		// Keep taskID == oc.TaskIDHex so opening.order_id matches request.request_id while tampered OutputHash + AnchorRoot produce a distinct SingleFlight key!
		var cheatSeats []seatReport
		if idx == 0 {
			cheatTaskID := taskID
			cheatTaskIDHex := oc.TaskIDHex

			tamperedFile := tamperP1OutputBatchLocalizedPatch(t, delivery.File, 24)
			parsedEntry, eErr := registry.Entry("illustrious-xl")
			if eErr != nil {
				t.Fatalf("registry.Entry cheat: %v", eErr)
			}
			parsedIn, pErr := imgvid.ParseRefInput(oc.OrderInput, parsedEntry.OrderInput)
			if pErr != nil {
				t.Fatalf("ParseRefInput cheat: %v", pErr)
			}
			cheatReq, aErr := imgvid.AssembleRefRequest(registry, regHash, oc.WorkUnits, imgvid.ImageGeneration, cheatTaskIDHex, parsedIn)
			if aErr != nil {
				t.Fatalf("AssembleRefRequest cheat: %v", aErr)
			}
			openHash := sha256.Sum256(openCopy)
			cheatRoot, _, _, rErr := imgvid.MM7AnchorTree(parsedEntry, cheatReq, tamperedFile, openHash, inHash)
			if rErr != nil {
				t.Fatalf("MM7AnchorTree cheat: %v", rErr)
			}
			cheatPacked, pkErr := auditmaterial.Pack(auditmaterial.Bundle{Files: []auditmaterial.File{
				{Name: auditmaterial.InputName, Data: oc.OrderInput},
				{Name: auditmaterial.OutputName, Data: tamperedFile},
				{Name: AuditMaterialOpeningName, Data: openCopy},
			}})
			if pkErr != nil {
				t.Fatalf("Pack cheat bundle: %v", pkErr)
			}
			cheatKey, _ := auditmaterial.NewKey()
			cheatEnv, sErr := auditmaterial.Seal("trueopen-testnet-1", cheatTaskID, cheatKey, cheatPacked)
			auditmaterial.ZeroBytes(cheatPacked)
			if sErr != nil {
				cheatKey.Zero()
				t.Fatalf("Seal cheat bundle: %v", sErr)
			}
			cEnvHash := sha256.Sum256(cheatEnv)
			cFP := auditmaterial.Fingerprint("trueopen-testnet-1", cheatTaskID, cheatKey)
			cOutHash := sha256.Sum256(tamperedFile)
			cLock := &taskv1.MaterialLockState{
				SizeBytes:      uint64(len(cheatEnv)),
				BundleHash:     cEnvHash[:],
				KeyFingerprint: cFP[:],
			}
			cFacts := facts
			cFacts.Receipt = &taskv1.InferReceiptState{
				WinnerWorker:           workerCfg.LocalIdentity.OperatorAddress,
				OutputHash:             cOutHash[:],
				OutputSizeBytes:        uint64(len(tamperedFile)),
				GeneratedTokenCount:    oc.WorkUnits,
				GenerationParamsDigest: bytes.Repeat([]byte{0x44}, 32),
				RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
					EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
					EvidenceHashOrRoot: cheatRoot[:],
					EncodedSizeBytes:   uint64(len(openCopy)),
				}},
			}
			cView := &taskv1.V1AuditMaterialViewV1{
				TaskId:       cheatTaskID[:],
				AuditKnown:   true,
				Sampled:      true,
				DrawHeight:   106,
				AnchorHeight: 101,
				Worker:       workerCfg.LocalIdentity.OperatorAddress,
				Panel:        view.Panel,
			}
			cheatSeats = run3SeatsConcurrent(cheatTaskID, cFacts, cView, cheatEnv, cheatKey, cLock)
			cheatKey.Zero()
			for _, csr := range cheatSeats {
				if len(csr.PrimaryMetrics) != 2 || csr.PrimaryMetrics[0] != v1verify.StepSlotReject || csr.PrimaryMetrics[1] != v1verify.StepSlotReject {
					t.Fatalf("H-7 / 中-6: expected 3/3 concurrent seats StepSlotReject [1000000, 1000000] on 24x24 localized patch, got %+v", cheatSeats)
				}
			}
		}

		st.Close()
		dw.DestroyMM7Stage(ctx, oc.TaskIDHex, "illustrious-xl")
		if pending := dw.PendingMM7Deletes(); len(pending) != 0 {
			t.Fatalf("%s expected 0 PendingMM7Deletes after DestroyMM7Stage, got %+v", oc.Name, pending)
		}

		reports = append(reports, caseReport{
			Name:             oc.Name,
			TaskID:           oc.TaskIDHex,
			WorkUnits:        oc.WorkUnits,
			AnchorRoot:       hex.EncodeToString(delivery.AnchorRoot[:]),
			OpeningSizeBytes: delivery.OpeningSizeBytes,
			OutputSizeBytes:  len(delivery.File),
			Honest3Seats:     honestSeats,
			TamperedPatch3:   cheatSeats,
			StageDestroyedOK: true,
		})
	}

	if outPath := strings.TrimSpace(os.Getenv("P1_R6_E2E_REPORT_OUT")); outPath != "" {
		payload, _ := json.MarshalIndent(map[string]any{
			"chain_id":                   "trueopen-testnet-1",
			"mtls_service_url":           serviceURL,
			"verifier_uds":               verifierUDS,
			"registry_sha256":            regSHA,
			"registration_hash":          regHash,
			"chain_model_id":             "0x" + chainModelIDHex,
			"yaml_known_fields_verified": []string{"worker-01.yaml", "ref-verifier-01.yaml", "ref-verifier-02.yaml", "ref-verifier-03.yaml"},
			"cases":                      reports,
		}, "", "  ")
		if err := os.WriteFile(outPath, append(payload, '\n'), 0o600); err != nil {
			t.Fatalf("write P1_R6_E2E_REPORT_OUT: %v", err)
		}
	}
}
