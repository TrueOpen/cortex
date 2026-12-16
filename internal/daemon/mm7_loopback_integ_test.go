package daemon

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/wire/auditmaterial"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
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

const testMM7LoopbackSecret = "mm7-loopback-shared-secret-2026-r3"

type mm7FakeV1Chain struct {
	mu                sync.Mutex
	height            uint64
	views             map[string]*taskv1.V1AuditMaterialViewV1
	v1FlagDeclared    bool
	v1ProtocolEnabled bool
}

func newMM7FakeV1Chain() *mm7FakeV1Chain {
	return &mm7FakeV1Chain{
		height:            100,
		views:             map[string]*taskv1.V1AuditMaterialViewV1{},
		v1FlagDeclared:    true,
		v1ProtocolEnabled: true,
	}
}

func (c *mm7FakeV1Chain) BillingCheckDeclared(context.Context) (enabled, declared bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.v1ProtocolEnabled, c.v1FlagDeclared, nil
}

func (c *mm7FakeV1Chain) AnchorAudit(context.Context, string) (*taskv1.AnchorAuditState, error) {
	return nil, chainclient.ErrNotFound
}

func (c *mm7FakeV1Chain) CommittedHeight(context.Context) (uint64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.height, nil
}

func (c *mm7FakeV1Chain) V1AuditMaterial(_ context.Context, taskID []byte) (*taskv1.V1AuditMaterialViewV1, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.views[hex.EncodeToString(taskID)]
	if !ok {
		return nil, chainclient.ErrNotFound
	}
	return v, nil
}

func (c *mm7FakeV1Chain) CommittedCurrentServiceKey(context.Context, string, string) (chainclient.ServiceKeySnapshot, uint64, error) {
	return chainclient.ServiceKeySnapshot{}, 0, chainclient.ErrNotFound
}

func (c *mm7FakeV1Chain) SelectedTaskBuilders(context.Context, string) ([]string, error) {
	return []string{"trueopen1builder"}, nil
}

func (c *mm7FakeV1Chain) setView(taskIDHex string, view *taskv1.V1AuditMaterialViewV1) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.views[strings.ToLower(taskIDHex)] = view
}

type mm7StaticProfileReader struct {
	profiles map[string]chainclient.CurrentModelProfileSnapshot
}

func (r mm7StaticProfileReader) CurrentModelProfile(_ context.Context, modelID, _ string) (chainclient.CurrentModelProfileSnapshot, error) {
	p, ok := r.profiles[strings.ToLower(modelID)]
	if !ok {
		return chainclient.CurrentModelProfileSnapshot{}, fmt.Errorf("unknown model %s", modelID)
	}
	return p, nil
}

func freeLoopbackPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func envWithPythonPath(base []string, pyPath string, extra ...string) []string {
	out := make([]string, 0, len(base)+len(extra)+1)
	for _, kv := range base {
		if strings.HasPrefix(kv, "PYTHONPATH=") {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "PYTHONPATH="+pyPath)
	out = append(out, extra...)
	return out
}

// buildCanonicalRGB8PNG constructs a minimal valid canonical 8-bit RGB PNG (IHDR, IDAT, IEND only)
// accepted by both imgvid.CheckReferencePNG and PIL.Image.open.
func buildCanonicalRGB8PNG(width, height uint32) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	writeChunk := func(typ string, data []byte) {
		_ = binary.Write(&out, binary.BigEndian, uint32(len(data)))
		out.WriteString(typ)
		out.Write(data)
		crc := crc32.NewIEEE()
		crc.Write([]byte(typ))
		crc.Write(data)
		_ = binary.Write(&out, binary.BigEndian, crc.Sum32())
	}
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8 // bit depth
	ihdr[9] = 2 // RGB8
	writeChunk("IHDR", ihdr)

	rowLen := 1 + int(width)*3
	raw := make([]byte, int(height)*rowLen)
	for y := 0; y < int(height); y++ {
		for x := 0; x < int(width); x++ {
			off := y*rowLen + 1 + x*3
			raw[off] = byte((x * 7) & 0xff)
			raw[off+1] = byte((y * 11) & 0xff)
			raw[off+2] = 0x5a
		}
	}
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	writeChunk("IDAT", zbuf.Bytes())
	writeChunk("IEND", nil)
	return out.Bytes()
}

func buildValidSafetensorsLoRA() ([]byte, string) {
	header := []byte(`{"lora_unet.down.weight":{"dtype":"F32","shape":[2,2],"data_offsets":[0,16]}}`)
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.LittleEndian, uint64(len(header)))
	buf.Write(header)
	buf.Write(make([]byte, 16))
	raw := buf.Bytes()
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

// TestMM7TwoPhaseStagePrepareFailureRetryAndKeyStoreDelete exercises the full
// cortexd two-phase stage IPC lifecycle (R2 A7), exact OpeningSizeBytes from
// x-trueopen-ivc-commitment-bytes (F-11), and n=2 multi-image canonical JSON
// packing with zero external Python dependency:
//  1. Generate n=2 order -> exact OpeningSizeBytes + multi_png.v1 output.bin;
//  2. EventTaskSampledForAudit -> immediate POST /internal/ivc/stage/{order_id}/pin;
//  3. First AuditMaterialPlane Advance hits KeyStore ErrCapacity on PreparePhase:
//     non-destructive GET ran once, DELETE did NOT run, worker stage remains intact;
//  4. Second Advance with restored KeyStore capacity retries non-destructive GET
//     from the worker stage, seals the bundle into KeyStore, and OnMaterialSealed
//     immediately sends DELETE /internal/ivc/stage/{order_id};
//  5. Later AWAITING_REUPLOAD re-seals directly from KeyStore.RetainedMaterial
//     without calling GET on the deleted worker stage;
//  6. Unsampled draw (DrawHeight != 0 && !Sampled) triggers immediate DELETE.
func TestMM7TwoPhaseStagePrepareFailureRetryAndKeyStoreDelete(t *testing.T) {
	ctx := context.Background()
	png0 := buildCanonicalRGB8PNG(32, 32)
	png1 := buildCanonicalRGB8PNG(32, 16)

	type mockStage struct {
		input   []byte
		output  []byte
		opening []byte
		pinned  bool
	}
	var (
		mu      sync.Mutex
		stages  = map[string]*mockStage{}
		pins    atomic.Int32
		gets    atomic.Int32
		deletes atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
			return
		}
		if r.Header.Get(imgvid.HeaderMM7Token) != testMM7LoopbackSecret {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == imgvid.MM7ReadyzPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "models": []string{"illustrious-xl"}})

		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			var req struct {
				Model string `json:"model"`
				N     int    `json:"n"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			orderID := r.Header.Get(imgvid.HeaderMM7OrderID)
			seedStr := r.Header.Get(imgvid.HeaderMM7Seed)
			inBytes, _ := base64.StdEncoding.DecodeString(r.Header.Get(imgvid.HeaderMM7InputB64))
			opening := []byte(`{"schema":"trueopen.mm7.ivo.v1","hook_version":"mm7-ivo-v2","order_id":"` + orderID + `","model_id":"` + req.Model + `","seed":` + seedStr + `,"meta":{},"pad":"` + strings.Repeat("z", 8500) + `"}` + "\n")
			sum := sha256.Sum256(opening)
			type item struct {
				B64JSON string `json:"b64_json"`
			}
			out := make([]item, req.N)
			pngs := make([][]byte, req.N)
			for i := 0; i < req.N; i++ {
				src := png0
				if i%2 == 1 {
					src = png1
				}
				pngs[i] = src
				out[i] = item{B64JSON: base64.StdEncoding.EncodeToString(src)}
			}
			packedOut, _ := imgvid.PackMM7MultiPNG(pngs)
			mu.Lock()
			stages[orderID] = &mockStage{
				input:   inBytes,
				output:  packedOut,
				opening: opening,
				pinned:  r.Header.Get(imgvid.HeaderMM7Pin) == "1",
			}
			mu.Unlock()
			w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(opening)))
			_ = json.NewEncoder(w).Encode(map[string]any{"data": out})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pin"):
			orderID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"), "/pin")
			pins.Add(1)
			mu.Lock()
			st, ok := stages[orderID]
			if ok {
				st.pinned = true
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": orderID, "pinned": true})

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/bundle"):
			orderID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"), "/bundle")
			gets.Add(1)
			mu.Lock()
			st, ok := stages[orderID]
			var env map[string]any
			if ok {
				env = map[string]any{
					"order_id":    orderID,
					"input_b64":   base64.StdEncoding.EncodeToString(st.input),
					"output_b64":  base64.StdEncoding.EncodeToString(st.output),
					"opening_b64": base64.StdEncoding.EncodeToString(st.opening),
				}
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(env)

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
			orderID := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			gets.Add(1)
			mu.Lock()
			st, ok := stages[orderID]
			var rawCopy []byte
			if ok {
				rawCopy = bytes.Clone(st.opening) // Non-destructive GET!
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sum := sha256.Sum256(rawCopy)
			w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(rawCopy)))
			_, _ = w.Write(rawCopy)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
			orderID := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
			deletes.Add(1)
			mu.Lock()
			_, ok := stages[orderID]
			delete(stages, orderID)
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"order_id": orderID, "destroyed": true})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	regJSON := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("33", 32) + `",
  "models": {
    "illustrious-xl": {
      "kind": "image",
      "calls_per_step": 1,
      "guidance_milli_min": 1000,
      "guidance_milli_max": 20000,
      "specs": [
        {"width": 256, "height": 256, "frames": null, "steps": 4, "batch_cap": 1, "n": 2, "work_units": 200}
      ]
    }
  }
}`
	regDir := t.TempDir()
	regPath := filepath.Join(regDir, "registry.json")
	if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	regHash, err := imgvid.ModelID(registry.EnvClassID, registry.Models["illustrious-xl"])
	if err != nil {
		t.Fatal(err)
	}

	chain := newMM7FakeV1Chain()
	mm7Client := &imgvid.MM7LoopbackClient{
		BaseURL:                        srv.URL,
		Secret:                         testMM7LoopbackSecret,
		AllowInsecurePlainHTTPForTests: true,
	}
	dw, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: mm7Client,
		Registry:    registry,
		StateDir:    t.TempDir(),
		Operator:    "trueopen1worker",
		Chain:       chain,
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1. Sampled n=2 order with PreparePhase failure -> non-destructive GET retry -> seal -> DELETE.
	taskID := sha256.Sum256([]byte("mm7-two-phase-retry-sampled"))
	taskIDHex := hex.EncodeToString(taskID[:])
	orderInput := []byte(`{"prompt":"two portraits","negative_prompt":"","seed":"42","guidance_milli":7000}`)
	delivery, err := dw.Generator(regHash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    taskIDHex,
		SessionID: strings.Repeat("11", 32),
		Input:     orderInput,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
		},
	})
	if err != nil {
		t.Fatalf("GenerateDiffusion n=2: %v", err)
	}
	if delivery.OpeningSizeBytes == imgvid.MM7DeferredOpeningSizeEstimate || delivery.OpeningSizeBytes < 8500 {
		t.Fatalf("expected exact OpeningSizeBytes from x-trueopen-ivc-commitment-bytes, got %d", delivery.OpeningSizeBytes)
	}
	unpacked, err := imgvid.UnpackMM7MultiPNG(delivery.File, 2)
	if err != nil || len(unpacked) != 2 || !bytes.Equal(unpacked[0], png0) || !bytes.Equal(unpacked[1], png1) {
		t.Fatalf("expected canonical multi_png.v1 with 2 PNGs, err=%v", err)
	}

	chain.setView(taskIDHex, &taskv1.V1AuditMaterialViewV1{
		TaskId:        taskID[:],
		AuditKnown:    true,
		Sampled:       true,
		DrawHeight:    105,
		Worker:        "trueopen1worker",
		MaterialKnown: true,
		Material: &taskv1.MaterialLockState{
			Phase:     taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_UPLOAD,
			DueHeight: 330,
		},
	})

	// First plane has a tiny 64-byte KeyStore cap so PreparePhase fails with ErrCapacity!
	tinyPlane := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{
		Keeper:    chain,
		Diffusion: dw,
		Limits:    auditmat.Limits{MaxBytes: 64, MaxTasks: 4},
	})
	taskHash := layout.StoredHash(codec.HashBytes([]byte("task-hash-" + taskIDHex)))
	if err := layout.InferAssignmentBatch(ctx, tinyPlane.cfg.Store, taskHash,
		layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(orderInput)), BuilderOperatorAddress: "trueopen1builder"},
		layout.InferRecord{TaskID: taskIDHex, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(delivery.File))},
	); err != nil {
		t.Fatal(err)
	}
	if err := tinyPlane.ObserveEvent(ctx, chainclient.KeeperEvent{
		RawType: eventTaskSampledForAudit,
		Worker:  "trueopen1worker",
		TaskID:  taskIDHex,
		Height:  105,
	}); err != nil {
		t.Fatal(err)
	}
	// R3-13 M-5: ObserveEvent must NEVER block on a synchronous loopback PinStage HTTP call!
	if pins.Load() != 0 {
		t.Fatalf("ObserveEvent must not run synchronous PinStage on poller path (M-5), pins=%d", pins.Load())
	}
	// Generation already ran 1 pre-sign GET (M-3).
	if gets.Load() != 1 {
		t.Fatalf("expected 1 pre-sign GET during generation (M-3), got %d", gets.Load())
	}

	// Attempt 1: GET succeeds (gets=2), PreparePhase fails with ErrCapacity -> DELETE must NOT run!
	_ = tinyPlane.advance(ctx, auditmat.TaskRef{TaskID: taskID, Builder: "trueopen1builder"})
	if gets.Load() != 2 || deletes.Load() != 0 {
		t.Fatalf("after PreparePhase ErrCapacity: gets=%d (want 2), deletes=%d (want 0)", gets.Load(), deletes.Load())
	}
	mu.Lock()
	stCur, stillStaged := stages[taskIDHex]
	stillPinned := stillStaged && stCur.pinned
	mu.Unlock()
	if !stillStaged || !stillPinned {
		t.Fatalf("staged commitment must remain intact and pinned when PreparePhase fails: staged=%v pinned=%v", stillStaged, stillPinned)
	}

	// Attempt 2: normal KeyStore capacity -> retries non-destructive GET (gets=3), seals into KeyStore,
	// drops bounded Go RAM cache copy (M-4), and keeps host-tmpfs worker stage alive until audit concludes (R3-7)!
	okPlane := newTestAuditMaterialPlane(t, AuditMaterialPlaneConfig{
		Keeper:    chain,
		Diffusion: dw,
		Limits:    auditmat.Limits{MaxBytes: 32 << 20, MaxTasks: 16},
	})
	if err := layout.InferAssignmentBatch(ctx, okPlane.cfg.Store, taskHash,
		layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(orderInput)), BuilderOperatorAddress: "trueopen1builder"},
		layout.InferRecord{TaskID: taskIDHex, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(delivery.File))},
	); err != nil {
		t.Fatal(err)
	}
	_ = okPlane.advance(ctx, auditmat.TaskRef{TaskID: taskID, Builder: "trueopen1builder"})
	if gets.Load() != 3 || deletes.Load() != 0 {
		t.Fatalf("after KeyStore seal: gets=%d (want 3), deletes=%d (want 0 until conclusion)", gets.Load(), deletes.Load())
	}
	dw.mm7Mu.Lock()
	_, inRAMAfterSeal := dw.mm7Cache[taskIDHex]
	dw.mm7Mu.Unlock()
	if inRAMAfterSeal {
		t.Fatal("expected bounded Go RAM cache entry dropped immediately on KeyStore seal (M-4)")
	}
	_, key, envBytes, hasRetained, rErr := okPlane.keys.RetainedMaterial(okPlane.cfg.ChainID, taskID)
	if rErr != nil || !hasRetained || len(envBytes) == 0 {
		t.Fatalf("expected sealed envelope retained in KeyStore: has=%v err=%v", hasRetained, rErr)
	}
	key.Zero()

	// Re-upload phase: decrypts from KeyStore.RetainedMaterial and re-seals under a new key
	// without ever hitting the worker stage!
	chain.setView(taskIDHex, &taskv1.V1AuditMaterialViewV1{
		TaskId:        taskID[:],
		AuditKnown:    true,
		Sampled:       true,
		DrawHeight:    105,
		Worker:        "trueopen1worker",
		MaterialKnown: true,
		Material: &taskv1.MaterialLockState{
			Phase:                   taskv1.V1MaterialPhaseV1_V1_MATERIAL_PHASE_V1_AWAITING_REUPLOAD,
			ReuploadRequestedHeight: 140,
			DueHeight:               365,
		},
	})
	okPlane.svc.Forget(taskID)
	_ = okPlane.advance(ctx, auditmat.TaskRef{TaskID: taskID, Builder: "trueopen1builder"})
	if gets.Load() != 3 {
		t.Fatalf("re-upload must read from KeyStore without hitting worker stage: gets=%d, want 3", gets.Load())
	}
	fps, fErr := okPlane.keys.Fingerprints(taskID)
	if fErr != nil || len(fps) != 2 {
		t.Fatalf("expected 2 sealed phase keys (upload + reupload-140) in KeyStore, got %d (%v)", len(fps), fErr)
	}

	// Audit concludes -> Destroy + OnV1AuditMaterialDone sends explicit DELETE (deletes=1)!
	_ = okPlane.keys.Destroy(taskID)
	dw.OnV1AuditMaterialDone(ctx, taskIDHex)
	if deletes.Load() != 1 {
		t.Fatalf("expected explicit DELETE on audit conclusion, deletes=%d (want 1)", deletes.Load())
	}

	// 2. Unsampled draw -> immediate DELETE on DiffusionWorker.Step.
	unsampledID := sha256.Sum256([]byte("mm7-two-phase-unsampled"))
	unsampledHex := hex.EncodeToString(unsampledID[:])
	if _, err := dw.Generator(regHash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    unsampledHex,
		SessionID: strings.Repeat("22", 32),
		Input:     orderInput,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
		},
	}); err != nil {
		t.Fatal(err)
	}
	chain.setView(unsampledHex, &taskv1.V1AuditMaterialViewV1{
		TaskId:     unsampledID[:],
		AuditKnown: true,
		Sampled:    false,
		DrawHeight: 110,
		Worker:     "trueopen1worker",
	})
	if err := dw.Step(ctx); err != nil {
		t.Fatalf("Step on unsampled draw: %v", err)
	}
	if deletes.Load() != 2 {
		t.Fatalf("expected immediate DELETE on unsampled draw, deletes=%d (want 2)", deletes.Load())
	}
}

func buildTestWAV22k(samples int) []byte {
	dataBytes := uint32(samples * 2)
	buf := make([]byte, 0, 44+int(dataBytes))
	buf = append(buf, "RIFF"...)
	buf = binary.LittleEndian.AppendUint32(buf, 36+dataBytes)
	buf = append(buf, "WAVEfmt "...)
	buf = binary.LittleEndian.AppendUint32(buf, 16)
	buf = binary.LittleEndian.AppendUint16(buf, 1)
	buf = binary.LittleEndian.AppendUint16(buf, 1)
	buf = binary.LittleEndian.AppendUint32(buf, 22050)
	buf = binary.LittleEndian.AppendUint32(buf, 44100)
	buf = binary.LittleEndian.AppendUint16(buf, 2)
	buf = binary.LittleEndian.AppendUint16(buf, 16)
	buf = append(buf, "data"...)
	buf = binary.LittleEndian.AppendUint32(buf, dataBytes)
	for i := 0; i < samples; i++ {
		buf = binary.LittleEndian.AppendUint16(buf, uint16(int16(i*19)))
	}
	return buf
}

// TestMM7R37RestartTTLBoundaryDroppedGetContainerAlarmR38Retry409AndR311R312
// exercises ALL 5 required R3-7 material lifecycle scenarios, M-4 bounded
// single-copy RAM cache, R3-8 409 retry before receipt signing, R3-11 missing
// whitelisted LoRA on verifier -> local error + ALARM (never FailureEvidence),
// and R3-12 / R3-13 (H-8, M-1, M-6, M-8) production deploy & profile guards.
func TestMM7R37RestartTTLBoundaryDroppedGetContainerAlarmR38Retry409AndR311R312(t *testing.T) {
	ctx := context.Background()
	png0 := buildCanonicalRGB8PNG(32, 32)
	wav0 := buildTestWAV22k(2205)
	loraBytes, loraSHA := buildValidSafetensorsLoRA()

	type stagedBundle struct {
		reqSig    string
		input     []byte
		output    []byte
		opening   []byte
		pinned    bool
		createdAt time.Time
	}

	var (
		mu             sync.Mutex
		stages         = map[string]*stagedBundle{}
		dropNextGetFor = map[string]bool{}
		always409For   = map[string]bool{}
		ttl            = 120 * time.Millisecond
	)

	sweepExpired := func() {
		now := time.Now()
		mu.Lock()
		for oid, st := range stages {
			if !st.pinned && now.Sub(st.createdAt) >= ttl {
				delete(stages, oid)
			}
		}
		mu.Unlock()
	}

	stopSweep := make(chan struct{})
	var sweepWG sync.WaitGroup
	sweepWG.Add(1)
	go func() {
		defer sweepWG.Done()
		tk := time.NewTicker(25 * time.Millisecond)
		defer tk.Stop()
		for {
			select {
			case <-stopSweep:
				return
			case <-tk.C:
				sweepExpired()
			}
		}
	}()
	t.Cleanup(func() {
		close(stopSweep)
		sweepWG.Wait()
	})

	makeWorkerHandler := func(servedModels []string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				_ = json.NewEncoder(w).Encode(map[string]any{"status": "ok"})
				return
			}
			if r.Header.Get(imgvid.HeaderMM7Token) != testMM7LoopbackSecret {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":"ivc_loopback_unauthorized","message":"bad secret"}}`))
				return
			}
			switch {
			case r.Method == http.MethodGet && r.URL.Path == imgvid.MM7ReadyzPath:
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "models": servedModels})

			case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
				var req struct {
					Model         string  `json:"model"`
					Prompt        string  `json:"prompt"`
					N             int     `json:"n"`
					GuidanceScale float64 `json:"guidance_scale"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				oid := r.Header.Get(imgvid.HeaderMM7OrderID)
				seedStr := r.Header.Get(imgvid.HeaderMM7Seed)
				inBytes, _ := base64.StdEncoding.DecodeString(r.Header.Get(imgvid.HeaderMM7InputB64))
				reqSig := fmt.Sprintf("%s|%s|%s|%x", req.Model, seedStr, req.Prompt, sha256.Sum256(inBytes))

				mu.Lock()
				if always409For[oid] {
					mu.Unlock()
					w.WriteHeader(http.StatusConflict)
					_, _ = w.Write([]byte(`{"error":{"code":"duplicate_ivc_order_id","message":"conflict"}}`))
					return
				}
				if existing, exists := stages[oid]; exists {
					if existing.reqSig != reqSig {
						mu.Unlock()
						w.WriteHeader(http.StatusConflict)
						_, _ = w.Write([]byte(`{"error":{"code":"duplicate_ivc_order_id","message":"stale stage"}}`))
						return
					}
					// R3-8 idempotent 200 OK replay for identical request!
					opSum := sha256.Sum256(existing.opening)
					opLen := len(existing.opening)
					mu.Unlock()
					w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(opSum[:]))
					w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(opLen))
					_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(png0)}}})
					return
				}
				op := []byte(`{"schema":"trueopen.mm7.ivo.v1","order_id":"` + oid + `","model_id":"` + req.Model + `","seed":` + seedStr + `,"meta":{}}` + "\n")
				opSum := sha256.Sum256(op)
				stages[oid] = &stagedBundle{
					reqSig:    reqSig,
					input:     inBytes,
					output:    png0,
					opening:   op,
					pinned:    r.Header.Get(imgvid.HeaderMM7Pin) == "1",
					createdAt: time.Now(),
				}
				mu.Unlock()
				w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(opSum[:]))
				w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(op)))
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(png0)}}})

			case r.Method == http.MethodPost && r.URL.Path == "/audio/speech":
				var req struct {
					Model string `json:"model"`
				}
				_ = json.NewDecoder(r.Body).Decode(&req)
				oid := r.Header.Get(imgvid.HeaderMM7OrderID)
				seedStr := r.Header.Get(imgvid.HeaderMM7Seed)
				inBytes, _ := base64.StdEncoding.DecodeString(r.Header.Get(imgvid.HeaderMM7InputB64))
				op := []byte(`{"schema":"trueopen.mm7.avo.v1","order_id":"` + oid + `","model_id":"` + req.Model + `","seed":` + seedStr + `,"sample_rate":22050,"merkle_root":"` + strings.Repeat("bb", 32) + `"}` + "\n")
				opSum := sha256.Sum256(op)
				mu.Lock()
				stages[oid] = &stagedBundle{
					reqSig:    "tts|" + oid,
					input:     inBytes,
					output:    wav0,
					opening:   op,
					pinned:    r.Header.Get(imgvid.HeaderMM7Pin) == "1",
					createdAt: time.Now(),
				}
				mu.Unlock()
				w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(opSum[:]))
				w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(op)))
				_, _ = w.Write(wav0)

			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pin"):
				oid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"), "/pin")
				mu.Lock()
				st, ok := stages[oid]
				if ok {
					st.pinned = true
				}
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "pinned": true})

			case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/bundle"):
				oid := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"), "/bundle")
				mu.Lock()
				if dropNextGetFor[oid] {
					delete(dropNextGetFor, oid)
					mu.Unlock()
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, hErr := hj.Hijack(); hErr == nil {
							_ = conn.Close()
							return
						}
					}
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				st, ok := stages[oid]
				var env map[string]any
				if ok {
					env = map[string]any{
						"order_id":    oid,
						"input_b64":   base64.StdEncoding.EncodeToString(st.input),
						"output_b64":  base64.StdEncoding.EncodeToString(st.output),
						"opening_b64": base64.StdEncoding.EncodeToString(st.opening),
					}
				}
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(env)

			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
				oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
				mu.Lock()
				if dropNextGetFor[oid] {
					delete(dropNextGetFor, oid)
					mu.Unlock()
					if hj, ok := w.(http.Hijacker); ok {
						if conn, _, hErr := hj.Hijack(); hErr == nil {
							_ = conn.Close()
							return
						}
					}
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				st, ok := stages[oid]
				var raw []byte
				if ok {
					raw = bytes.Clone(st.opening)
				}
				mu.Unlock()
				if !ok {
					w.WriteHeader(http.StatusNotFound)
					return
				}
				sum := sha256.Sum256(raw)
				w.Header().Set(imgvid.HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
				w.Header().Set(imgvid.HeaderMM7CommitmentBytes, strconv.Itoa(len(raw)))
				_, _ = w.Write(raw)

			case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/"):
				oid := strings.TrimPrefix(r.URL.Path, imgvid.MM7StageRoutePrefix+"/")
				mu.Lock()
				_, ok := stages[oid]
				delete(stages, oid)
				mu.Unlock()
				_ = json.NewEncoder(w).Encode(map[string]any{"order_id": oid, "destroyed": ok})

			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}
	}

	imgSrv := httptest.NewServer(makeWorkerHandler([]string{"flux-dev-fp8"}))
	defer imgSrv.Close()
	ttsSrv := httptest.NewServer(makeWorkerHandler([]string{"piper-zh-cn-huayan"}))
	defer ttsSrv.Close()

	regJSON := `{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("44", 32) + `",
  "models": {
    "m13-flux": {
      "kind": "image",
      "worker_model": "flux-dev-fp8",
      "calls_per_step": 1,
      "specs": [
        {"width": 256, "height": 256, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 100, "references": 0, "loras": 0},
        {"width": 256, "height": 256, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 150, "references": 0, "loras": 1}
      ],
      "order_input": {
        "form": "imgvid-ref-v1",
        "guidance_milli_min": 3500,
        "guidance_milli_max": 3500,
        "negative_prompt": "any",
        "reference_roles": ["image"],
        "reference": {"format": "png-rgb8", "width": 64, "height": 64, "max_bytes": 262144},
        "lora": {
          "form": "imgvid-lora-v1",
          "max_loras": 2,
          "scale_milli_min": 0,
          "scale_milli_max": 1500,
          "apply": "peft",
          "file": {"format": "safetensors-lora-v1", "max_bytes": 10485760}
        }
      }
    },
    "m16-piper": {
      "kind": "speech",
      "worker_model": "piper-zh-cn-huayan",
      "samples_per_frame": 1,
      "speech": {
        "input": "mm7-tts-v1",
        "units": "weighted-v1",
        "speed_milli_min": 500,
        "speed_milli_max": 2000,
        "sample_rate": 22050,
        "channels": 1,
        "chunk_samples": 1024,
        "voices": ["zh_CN-huayan-medium"]
      },
      "specs": [{"max_units": 128, "max_frames": 220500, "work_units": 40}]
    },
    "unserved-cosy": {
      "kind": "speech",
      "worker_model": "cosyvoice2-0.5b",
      "samples_per_frame": 1,
      "speech": {
        "input": "mm7-tts-v1",
        "units": "weighted-v1",
        "sample_rate": 24000,
        "channels": 1,
        "chunk_samples": 1024,
        "voices": ["v1"]
      },
      "specs": [{"max_units": 128, "max_frames": 240000, "work_units": 90}]
    },
    "nonv1-video": {
      "kind": "video",
      "profile": "ivc4",
      "calls_per_step": 1,
      "b_lat": 4,
      "specs": [{"width": 256, "height": 256, "frames": 17, "steps": 4, "batch_cap": 1, "work_units": 500}]
    }
  }
}`
	rootDir := t.TempDir()
	regPath := filepath.Join(rootDir, "registry.json")
	if err := os.WriteFile(regPath, []byte(regJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256([]byte(regJSON))
	registry, err := LoadDiffusionRegistry(regPath, hex.EncodeToString(regSum[:]))
	if err != nil {
		t.Fatal(err)
	}
	m13Hash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["m13-flux"])
	m16Hash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["m16-piper"])
	cosyHash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["unserved-cosy"])
	videoHash, _ := imgvid.ModelID(registry.EnvClassID, registry.Models["nonv1-video"])

	loraRoot := filepath.Join(rootDir, "loras")
	if err := os.MkdirAll(loraRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(loraRoot, "flux.safetensors"), loraBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	catPath := filepath.Join(rootDir, "lora_catalog.yaml")
	catYAML := fmt.Sprintf("lora_root: %s\nloras:\n  - lora_id: flux-wl\n    filename: flux.safetensors\n    sha256: %s\n    compatible_models: [\"flux-dev-fp8\"]\n    max_weight: 1.5\n", loraRoot, loraSHA)
	if err := os.WriteFile(catPath, []byte(catYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loraCatalog, err := imgvid.LoadMM7LoraCatalog(catPath)
	if err != nil {
		t.Fatal(err)
	}

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	chain := newMM7FakeV1Chain()
	stateDir := filepath.Join(rootDir, "miner-state")

	var builderLoraHits atomic.Int32
	newWorkerOnState := func(secret string, cat *imgvid.MM7LoraCatalog) *DiffusionWorker {
		cl := &imgvid.MM7LoopbackClient{
			BaseURL: imgSrv.URL,
			ModelBaseURLs: map[string]string{
				"flux-dev-fp8":       imgSrv.URL,
				"piper-zh-cn-huayan": ttsSrv.URL,
			},
			Secret:                         secret,
			LoraCatalog:                    cat,
			AllowTestRecomputeBackend:      true,
			AllowInsecurePlainHTTPForTests: true,
		}
		w, wErr := NewDiffusionWorker(DiffusionWorkerConfig{
			MM7Loopback:        cl,
			Registry:           registry,
			StateDir:           stateDir,
			Operator:           "trueopen1worker",
			Chain:              chain,
			MM7CacheMaxEntries: 2, // M-4 bounded single-copy cache test!
			LoraSources: func(context.Context, string, string, uint32) ([]imgvid.LoraSource, error) {
				builderLoraHits.Add(1)
				return nil, errors.New("builder LoRA store must NEVER be queried in MM7 mode")
			},
			Logger: logger,
		})
		if wErr != nil {
			t.Fatal(wErr)
		}
		return w
	}

	makeSnap := func(regHash string) chainclient.CurrentProfileSnapshot {
		var s chainclient.CurrentProfileSnapshot
		s.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
		s.VerificationProfile.EvidenceSchema.SchemaVersion = 1
		s.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
			EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
			CommitmentSchemaVersion: 3,
			MaxEncodedSizeBytes:     chainclient.NewUint64String(16 << 20),
			RegistrationHash:        regHash,
		}}
		return s
	}

	// --- R3-12 & R3-13 (H-8, M-1, M-6, M-8): Readiness, Per-Model URLs, Non-V1 Refusal, Catalog Required ---
	badSecretWorker := newWorkerOnState("wrong-secret-0123456789", loraCatalog)
	if err := badSecretWorker.Probe(ctx); err == nil {
		t.Fatal("H-8: expected authenticated /internal/ivc/readyz Probe to fail closed on wrong secret")
	}
	if err := badSecretWorker.ServesProfile(makeSnap(m13Hash)); err == nil {
		t.Fatal("H-8: expected ServesProfile to refuse profile when authenticated readyz fails")
	}

	noCatalogWorker := newWorkerOnState(testMM7LoopbackSecret, nil)
	if err := noCatalogWorker.Probe(ctx); err != nil {
		t.Fatalf("Probe with valid secret: %v", err)
	}
	if err := noCatalogWorker.ServesProfile(makeSnap(m13Hash)); err == nil {
		t.Fatal("M-8: expected ServesProfile to refuse LoRA profile when mm7_lora_catalog_path is unset")
	}
	if err := noCatalogWorker.ServesProfile(makeSnap(m16Hash)); err != nil {
		t.Fatalf("M-1: expected ServesProfile to accept mapped M16 Piper profile without LoRA catalog: %v", err)
	}
	if err := noCatalogWorker.ServesProfile(makeSnap(cosyHash)); err == nil {
		t.Fatal("M-1: expected ServesProfile to refuse unserved cosyvoice2-0.5b profile")
	}
	if err := noCatalogWorker.ServesProfile(makeSnap(videoHash)); err == nil {
		t.Fatal("M-6: expected ServesProfile to refuse non-V1 ivc4 video profile in MM7 mode")
	}

	dw1 := newWorkerOnState(testMM7LoopbackSecret, loraCatalog)
	if err := dw1.Probe(ctx); err != nil {
		t.Fatalf("dw1 Probe: %v", err)
	}
	if err := dw1.ServesProfile(makeSnap(m13Hash)); err != nil {
		t.Fatalf("dw1 ServesProfile M13: %v", err)
	}
	// M-6: Chain with v1_protocol_enabled=false refused by ServesProfile, and ensureServed never nil-panics!
	chain.mu.Lock()
	chain.v1ProtocolEnabled = false
	chain.mu.Unlock()
	if err := dw1.ServesProfile(makeSnap(m16Hash)); err == nil {
		t.Fatal("M-6: expected ServesProfile to refuse profile when chain v1_protocol_enabled is false")
	}
	chain.mu.Lock()
	chain.v1ProtocolEnabled = true
	chain.mu.Unlock()
	if err := dw1.ensureServed(ctx, diffusionTaskRecord{TaskID: strings.Repeat("aa", 32), MM7Loopback: true}); err == nil {
		t.Fatal("M-6: expected ensureServed to refuse legacy anchor-audit opening in MM7 mode without panic")
	}

	// --- R3-7(a): cortexd Restart Between Generation and Draw + M-8 Zero Builder LoRA Fetch ---
	restartID := sha256.Sum256([]byte("r3-7a-restart-between-gen-and-draw"))
	restartHex := hex.EncodeToString(restartID[:])
	loraOrderIn := []byte(fmt.Sprintf(
		`{"prompt":"restart survival","negative_prompt":"","seed":"101","guidance_milli":3500,"reference_images":[],"loras":[{"sha256":%q,"scale_milli":1000}]}`,
		loraSHA,
	))
	restartDeliv, err := dw1.Generator(m13Hash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    restartHex,
		SessionID: strings.Repeat("a1", 32),
		Input:     loraOrderIn,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 150},
		},
	})
	if err != nil {
		t.Fatalf("dw1 GenerateDiffusion: %v", err)
	}
	if builderLoraHits.Load() != 0 {
		t.Fatalf("M-8: Builder LoRA store was queried %d times in MM7 mode", builderLoraHits.Load())
	}

	// Simulate cortexd restart: discard dw1 (wiping Go RAM mm7Cache) and start dw2 on the same StateDir!
	dw1 = nil
	dw2 := newWorkerOnState(testMM7LoopbackSecret, loraCatalog)
	dw2.mm7Mu.Lock()
	_, cachedAfterRestart := dw2.mm7Cache[restartHex]
	_, knownAfterRestart := dw2.mm7KnownTasks[restartHex]
	dw2.mm7Mu.Unlock()
	if cachedAfterRestart || !knownAfterRestart {
		t.Fatalf("R3-7(a): expected empty RAM cache and rebuilt on-disk known index after restart (cached=%v known=%v)", cachedAfterRestart, knownAfterRestart)
	}

	// --- R3-7(b): Sampled Event Arriving AFTER Unpinned TTL (survives via x-trueopen-ivc-pin: 1 at generation) ---
	time.Sleep(320 * time.Millisecond) // > 2.5x worker TTL (120ms)!

	st, err := store.Open(ctx, filepath.Join(rootDir, "audit-store"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ev, err := evidence.NewStore(filepath.Join(rootDir, "audit-ev"), &evidence.LayoutStoreIndex{Store: st})
	if err != nil {
		t.Fatal(err)
	}
	recordInfer := func(tidHex string, inRaw, outRaw []byte) {
		th := layout.StoredHash(codec.HashBytes([]byte("th-" + tidHex)))
		if lErr := layout.InferAssignmentBatch(ctx, st, th,
			layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(inRaw)), BuilderOperatorAddress: "trueopen1builder"},
			layout.InferRecord{TaskID: tidHex, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(outRaw))},
		); lErr != nil {
			t.Fatal(lErr)
		}
	}
	recordInfer(restartHex, loraOrderIn, restartDeliv.File)
	src2 := auditMaterialSource{evidence: ev, store: st, diffusion: dw2}

	// --- R3-7(d): First GET Response Dropped Mid-Stream -> Retried GET Succeeds! ---
	mu.Lock()
	dropNextGetFor[restartHex] = true
	mu.Unlock()
	if _, dErr := src2.Bundle(ctx, auditmat.TaskRef{TaskID: restartID}); dErr == nil {
		t.Fatal("R3-7(d): expected first Bundle() with dropped TCP GET response to return retryable error")
	}
	recoveredBundle, bErr := src2.Bundle(ctx, auditmat.TaskRef{TaskID: restartID})
	if bErr != nil {
		t.Fatalf("R3-7(a,b,d): Bundle recovery after cortexd restart, post-TTL draw, and dropped GET failed: %v", bErr)
	}
	gotIn, _ := recoveredBundle.Get(auditmaterial.InputName)
	gotOut, _ := recoveredBundle.Get(auditmaterial.OutputName)
	gotOpen, _ := recoveredBundle.Get(AuditMaterialOpeningName)
	if !bytes.Equal(gotIn, loraOrderIn) || !bytes.Equal(gotOut, restartDeliv.File) || sha256.Sum256(gotOpen) != restartDeliv.OpeningHash {
		t.Fatal("R3-7(a): recovered bundle bytes do not match committed hashes")
	}
	recoveredBundle.Zero()
	dw2.OnV1AuditMaterialDone(ctx, restartHex)

	// --- R3-7(c): TTL Boundary Concurrent Pin vs Sweep Lock ---
	boundaryCl := &imgvid.MM7LoopbackClient{BaseURL: imgSrv.URL, Secret: testMM7LoopbackSecret, AllowInsecurePlainHTTPForTests: true}
	for trial := 0; trial < 24; trial++ {
		bSum := sha256.Sum256([]byte(fmt.Sprintf("r3-7c-ttl-boundary-%d", trial)))
		bHex := hex.EncodeToString(bSum[:])
		op := []byte(`{"schema":"trueopen.mm7.ivo.v1","order_id":"` + bHex + `","model_id":"flux-dev-fp8","seed":1,"meta":{}}` + "\n")
		opSHA := sha256.Sum256(op)
		mu.Lock()
		stages[bHex] = &stagedBundle{
			reqSig:    "boundary",
			input:     []byte("{}"),
			output:    png0,
			opening:   op,
			pinned:    false,
			createdAt: time.Now().Add(-ttl + 2*time.Millisecond),
		}
		mu.Unlock()

		var wg sync.WaitGroup
		var pinErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			time.Sleep(time.Millisecond)
			sweepExpired()
		}()
		go func() {
			defer wg.Done()
			pinErr = boundaryCl.PinStage(ctx, bHex)
		}()
		wg.Wait()
		if pinErr == nil {
			// Pin won under shared lock -> subsequent GET MUST succeed!
			if _, rErr := boundaryCl.ReadStage(ctx, bHex, opSHA); rErr != nil {
				t.Fatalf("R3-7(c) trial %d: PinStage succeeded at TTL boundary but ReadStage failed: %v", trial, rErr)
			}
			_, _ = boundaryCl.DestroyStage(ctx, bHex)
		} else {
			// Sweep won under shared lock -> stage must be cleanly absent!
			if _, rErr := boundaryCl.ReadStage(ctx, bHex, opSHA); rErr == nil {
				t.Fatalf("R3-7(c) trial %d: PinStage returned 404 but stage still existed", trial)
			}
		}
	}

	// --- M-4: Bounded Single-Copy Cache Eviction + Seamless /bundle Recovery ---
	var m4IDs [3][32]byte
	var m4Delivs [3]worker.DiffusionDelivery
	m4In := []byte(`{"text":"你好","voice":"zh_CN-huayan-medium","speed_milli":1000,"seed":"88"}`)
	for i := 0; i < 3; i++ {
		m4IDs[i] = sha256.Sum256([]byte(fmt.Sprintf("m4-bounded-cache-%d", i)))
		idHex := hex.EncodeToString(m4IDs[i][:])
		deliv, gErr := dw2.Generator(m16Hash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    idHex,
			SessionID: strings.Repeat("b2", 32),
			Input:     m4In,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 40},
			},
		})
		if gErr != nil {
			t.Fatalf("M-4 GenerateDiffusion #%d: %v", i, gErr)
		}
		m4Delivs[i] = deliv
	}
	dw2.mm7Mu.Lock()
	cacheCount := len(dw2.mm7Cache)
	_, firstStillCached := dw2.mm7Cache[hex.EncodeToString(m4IDs[0][:])]
	dw2.mm7Mu.Unlock()
	if cacheCount != 2 || firstStillCached {
		t.Fatalf("M-4: expected mm7Cache capped at 2 entries with oldest evicted (len=%d firstStillCached=%v)", cacheCount, firstStillCached)
	}
	firstHex := hex.EncodeToString(m4IDs[0][:])
	recordInfer(firstHex, m4In, m4Delivs[0].File)
	evictedBundle, eErr := src2.Bundle(ctx, auditmat.TaskRef{TaskID: m4IDs[0]})
	if eErr != nil {
		t.Fatalf("M-4: evicted cache entry failed to recover from worker /bundle: %v", eErr)
	}
	evictedBundle.Zero()
	for i := 0; i < 3; i++ {
		dw2.OnV1AuditMaterialDone(ctx, hex.EncodeToString(m4IDs[i][:]))
	}

	// --- R3-7(e): Simulated Worker Container Restart (Stage Lost) -> Emits ALARM ---
	lostID := sha256.Sum256([]byte("r3-7e-container-restart-lost-stage"))
	lostHex := hex.EncodeToString(lostID[:])
	plainIn := []byte(`{"prompt":"container restart","negative_prompt":"","seed":"55","guidance_milli":3500,"reference_images":[],"loras":[]}`)
	lostDeliv, err := dw2.Generator(m13Hash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    lostHex,
		SessionID: strings.Repeat("c3", 32),
		Input:     plainIn,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	recordInfer(lostHex, plainIn, lostDeliv.File)
	// Wipe both Go RAM cache and worker stage (simulating container restart without host tmpfs).
	dw2.evictMM7Cache(lostHex)
	mu.Lock()
	delete(stages, lostHex)
	mu.Unlock()
	logBuf.Reset()
	if _, lErr := src2.Bundle(ctx, auditmat.TaskRef{TaskID: lostID}); lErr == nil {
		t.Fatal("R3-7(e): expected Bundle() to fail closed when worker container lost stage")
	}
	if !strings.Contains(logBuf.String(), AlarmMM7SampledMaterialMissing) {
		t.Fatalf("R3-7(e): expected structured ALARM %q in logs, got:\n%s", AlarmMM7SampledMaterialMissing, logBuf.String())
	}

	// --- R3-8 (H-3): 409 Before Receipt Signing Deletes Stale Stage & Retries; 409 Never Permanent ---
	retry409ID := sha256.Sum256([]byte("r3-8-stale-409-retry"))
	retry409Hex := hex.EncodeToString(retry409ID[:])
	mu.Lock()
	stages[retry409Hex] = &stagedBundle{
		reqSig:    "stale-mismatch-signature",
		input:     []byte("stale"),
		output:    png0,
		opening:   []byte("{}"),
		pinned:    true,
		createdAt: time.Now(),
	}
	mu.Unlock()
	if _, rErr := dw2.Generator(m13Hash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    retry409Hex,
		SessionID: strings.Repeat("d4", 32),
		Input:     plainIn,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
		},
	}); rErr != nil {
		t.Fatalf("R3-8: expected 409 before receipt signing to DELETE stale stage and succeed on retry: %v", rErr)
	}
	dw2.OnV1AuditMaterialDone(ctx, retry409Hex)

	pers409ID := sha256.Sum256([]byte("r3-8-persistent-409-retryable"))
	pers409Hex := hex.EncodeToString(pers409ID[:])
	mu.Lock()
	always409For[pers409Hex] = true
	mu.Unlock()
	_, p409Err := dw2.Generator(m13Hash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    pers409Hex,
		SessionID: strings.Repeat("e5", 32),
		Input:     plainIn,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
		},
	})
	if p409Err == nil || !builderclient.IsRetryable(p409Err) {
		t.Fatalf("R3-8: persistent 409 must ALWAYS be retryable (never a permanent refusal), got %v", p409Err)
	}

	// --- R3-11 (H-7): Missing Whitelisted LoRA on Verifier -> Local Error + ALARM (Never FailureEvidence!) ---
	vTaskID := sha256.Sum256([]byte("r3-11-verifier-missing-lora"))
	vTaskHex := hex.EncodeToString(vTaskID[:])
	vDeliv, err := dw2.Generator(m13Hash).GenerateDiffusion(ctx, worker.DiffusionTask{
		TaskID:    vTaskHex,
		SessionID: strings.Repeat("f6", 32),
		Input:     loraOrderIn,
		Generation: nodewire.GenerationContext{
			TaskType: 5,
			Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 150},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	recordInfer(vTaskHex, loraOrderIn, vDeliv.File)
	vBundle, err := src2.Bundle(ctx, auditmat.TaskRef{TaskID: vTaskID})
	if err != nil {
		t.Fatal(err)
	}
	defer vBundle.Zero()

	// Remove the whitelisted .safetensors file on a separate Verifier catalog directory!
	verifLoraDir := filepath.Join(rootDir, "verifier-missing-loras")
	_ = os.MkdirAll(verifLoraDir, 0o755)
	verifCatPath := filepath.Join(rootDir, "verifier_lora_catalog.yaml")
	_ = os.WriteFile(verifCatPath, []byte(fmt.Sprintf("lora_root: %s\nloras:\n  - lora_id: flux-wl\n    filename: missing.safetensors\n    sha256: %s\n    compatible_models: [\"flux-dev-fp8\"]\n    max_weight: 1.5\n", verifLoraDir, loraSHA)), 0o600)
	verifCatalog, err := imgvid.LoadMM7LoraCatalog(verifCatPath)
	if err != nil {
		t.Fatal(err)
	}

	var verifLog bytes.Buffer
	verifLogger := slog.New(slog.NewJSONHandler(&verifLog, &slog.HandlerOptions{Level: slog.LevelDebug}))
	modelIDHex := strings.Repeat("77", 32)
	modelIDBytes, _ := hex.DecodeString(modelIDHex)
	var snap chainclient.CurrentModelProfileSnapshot
	snap.Profile = makeSnap(m13Hash)
	snap.Profile.TaskTypes = []string{"IMAGE_GENERATION"}

	panelStore := DiffusionPanelStore{Dir: filepath.Join(rootDir, "v1-panel-mat")}
	// Checker binary is never even reached when local LoRA fails closed first!
	noopChecker := imgvid.NewChecker("/usr/bin/false", nil, rootDir, filepath.Join(rootDir, "chk-work"))
	stepComp := v1verify.StepComputer{
		Decide: func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			return imgvid.Decide(ctx, task, registry, m, panelStore, noopChecker)
		},
		Profiles: mm7StaticProfileReader{profiles: map[string]chainclient.CurrentModelProfileSnapshot{modelIDHex: snap}},
		Extra:    WrapWithLocalLoraMaterialLogger(nil, "", verifCatalog, verifLogger),
		WorkUnits: func(context.Context, [32]byte) (uint64, error) {
			return 150, nil
		},
	}
	inHash := sha256.Sum256(loraOrderIn)
	outHash := sha256.Sum256(vDeliv.File)
	stepSeed := sha256.Sum256([]byte("r3-11-seed"))
	_, compErr := stepComp.Compute(ctx, v1verify.ComputeInput{
		ChainID:  "trueopen-devnet-1",
		TaskID:   vTaskID,
		Verifier: "trueopen1verifier",
		Facts: v1verify.Facts{
			TaskType:          sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION,
			AcceptedInputHash: inHash[:],
			ModelID:           modelIDBytes,
			ProfileVersion:    1,
			Receipt: &taskv1.InferReceiptState{
				WinnerWorker:        "trueopen1worker",
				OutputHash:          outHash[:],
				OutputSizeBytes:     uint64(len(vDeliv.File)),
				GeneratedTokenCount: 150,
				RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
					EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
					EvidenceHashOrRoot: vDeliv.AnchorRoot[:],
					EncodedSizeBytes:   vDeliv.OpeningSizeBytes,
				}},
			},
		},
		View: &taskv1.V1AuditMaterialViewV1{
			TaskId:     vTaskID[:],
			AuditKnown: true,
			Sampled:    true,
			Panel: &taskv1.V1PanelAssignmentState{
				StepSeed: stepSeed[:],
				Judge: &taskv1.V1JudgeSnapshotV1{
					StepPassMaxFp_1E6:       []uint32{500_000, 500_000},
					StepHardRejectMinFp_1E6: []uint32{1_000_000, 1_000_000},
				},
			},
		},
		Bundle: vBundle,
	})
	if compErr == nil {
		t.Fatal("R3-11: expected local error when whitelisted LoRA is missing on verifier")
	}
	if errors.Is(compErr, v1verify.ErrWorkerEvidenceInvalid) {
		t.Fatalf("R3-11 CRITICAL: missing whitelisted LoRA on verifier produced ErrWorkerEvidenceInvalid (FailureEvidence against miner!): %v", compErr)
	}
	if !strings.Contains(verifLog.String(), AlarmMM7VerifierLoraMissing) {
		t.Fatalf("R3-11: expected structured ALARM %q on verifier, got:\n%s", AlarmMM7VerifierLoraMissing, verifLog.String())
	}
	dw2.OnV1AuditMaterialDone(ctx, vTaskHex)
}

func locateMM7Worker(t *testing.T) (workerPy, workerSrc string) {
	t.Helper()
	requireWorker := os.Getenv("MM7_REQUIRE_REAL_WORKER") == "1"

	workerSrcCandidates := []string{
		os.Getenv("MM7_WORKER_SRC"),
	}
	workerPyCandidates := []string{
		os.Getenv("MM7_WORKER_PYTHON"),
		"python3",
	}
	for _, s := range workerSrcCandidates {
		if s == "" {
			continue
		}
		if info, err := os.Stat(filepath.Join(s, "common", "ivc_stage_api.py")); err != nil || !info.Mode().IsRegular() {
			continue
		}
		for _, p := range workerPyCandidates {
			if p == "" {
				continue
			}
			bin, err := exec.LookPath(p)
			if err != nil {
				continue
			}
			cmd := exec.Command(bin, "-c", "import fastapi, uvicorn, PIL, yaml, numpy; from common.ivc_loopback import HEADER_IVC_COMMITMENT_BYTES, read_staged_commitment; from image_worker.ivc_hooks import ImageCommitmentTrace; print('WORKER_OK')")
			cmd.Env = envWithPythonPath(os.Environ(), s)
			if out, err := cmd.CombinedOutput(); err == nil && strings.Contains(string(out), "WORKER_OK") {
				workerPy = bin
				workerSrc = s
				break
			}
		}
		if workerPy != "" {
			break
		}
	}
	if workerPy == "" || workerSrc == "" {
		if requireWorker {
			t.Fatalf("MM7_REQUIRE_REAL_WORKER=1 but REWORK3 worker python/src not available (workerPy=%q workerSrc=%q)", workerPy, workerSrc)
		}
		t.Skipf("skipping cross-process test: REWORK3 worker python/src not available")
	}
	return workerPy, workerSrc
}

func locateMM7WorkerAndIVC(t *testing.T) (workerPy, workerSrc, ivcPy, ivcRoot string) {
	t.Helper()
	workerPy, workerSrc = locateMM7Worker(t)
	requireIVC := os.Getenv("MM7_REQUIRE_REAL_IVC") == "1"

	ivcRootCandidates := []string{
		os.Getenv("MM7_IVC_ROOT"),
	}
	ivcPyCandidates := []string{
		os.Getenv("MM7_IVC_PYTHON"),
		workerPy,
		"python3",
	}
	for _, root := range ivcRootCandidates {
		if root == "" {
			continue
		}
		if info, err := os.Stat(filepath.Join(root, "ivc_audio", "mm7_verifier_service.py")); err != nil || !info.Mode().IsRegular() {
			continue
		}
		for _, p := range ivcPyCandidates {
			if p == "" {
				continue
			}
			bin, err := exec.LookPath(p)
			if err != nil {
				continue
			}
			cmd := exec.Command(bin, "-c", "import yaml, PIL, numpy, ivc_audio.mm7_v1_cli, ivc_audio.mm7_verifier_service; print('IVC_OK')")
			cmd.Env = envWithPythonPath(os.Environ(), root)
			if out, err := cmd.CombinedOutput(); err == nil && strings.Contains(string(out), "IVC_OK") {
				ivcPy = bin
				ivcRoot = root
				break
			}
		}
		if ivcPy != "" {
			break
		}
	}
	if ivcPy == "" || ivcRoot == "" {
		if requireIVC {
			t.Fatalf("MM7_REQUIRE_REAL_IVC=1 but real ivc_audio.mm7_v1_cli + mm7_verifier_service not available (ivcPy=%q ivcRoot=%q)", ivcPy, ivcRoot)
		}
		t.Skipf("skipping cross-process test: real ivc_audio.mm7_verifier_service not available yet")
	}
	return workerPy, workerSrc, ivcPy, ivcRoot
}

const mm7WorkerRunnerPy = `import hashlib
import math
import os
import sys
import threading
from pathlib import Path
from typing import Iterator

import numpy as np
import uvicorn
from PIL import Image

from common.audio_stream import AudioChunk
from common.auth import BearerAuthVerifier
from common.config import CardConfig, ModelEntry, WorkerConfig, load_lora_catalog
from common.ivc_loopback import (
    AUDIO_FISH_LEAF_LAYOUT,
    AUDIO_PIPER_LEAF_LAYOUT,
    current_ivc_order_context,
    encode_z64,
)
from common.logging import configure_logging
from common.lora_registry import LoraRegistry
from common.supervisor import WorkerSupervisor
from image_worker.app import create_image_app
from image_worker.contracts import ImageGenerationParams
from image_worker.ivc_hooks import (
    ImageCommitmentTrace,
    attach_image_trace_to_order_context,
    build_image_request_params,
    canonical_loras_commitment_sha256,
)
from ivc_audio.mm7_verifier_service import deterministic_test_reference_step_bytes
from tts_cpu_worker.server import TtsEngineRegistry, create_tts_app
import tts_gpu_worker.ivc_hooks as gpu_ivc_hooks
from tts_gpu_worker.engines import validate_image_pool_gpu_isolation
from tts_gpu_worker.server import (
    TtsEngineRegistry as GpuTtsEngineRegistry,
    create_tts_app as create_gpu_backed_tts_app,
)


def clean_prompt_text(prompt: str) -> str:
    return prompt.replace("TAMPER_STEP_1", "").replace("TAMPER_OMIT_LORAS", "").strip()


def synthesize_speech_harmonic_pcm(sample_rate: int, total_samples: int, voiced_frames_20ms: int) -> bytes:
    frame_w = sample_rate // 50
    voiced_samples = min(total_samples, voiced_frames_20ms * frame_w)
    sig = np.zeros(total_samples, dtype=np.float64)
    t = np.arange(voiced_samples, dtype=np.float64) / float(sample_rate)
    # Speech-band 440 Hz fundamental + 5.2 kHz sibilant harmonic with smooth fade envelope
    # so C3 (RMS & voiced ratio), C4 (clip & jump rate), and C5 (R_HF dB) all pass calibrated M16/M17 bounds.
    voiced = (
        0.105 * math.sqrt(2.0) * np.sin(2.0 * math.pi * 440.0 * t)
        + 0.025 * math.sqrt(2.0) * np.sin(2.0 * math.pi * 5200.0 * t)
    )
    fade = min(128, voiced_samples // 4)
    if fade > 0:
        ramp = np.linspace(0.0, 1.0, fade, dtype=np.float64)
        voiced[:fade] *= ramp
        voiced[-fade:] *= ramp[::-1]
    sig[:voiced_samples] = voiced
    pcm_i16 = np.clip(np.round(sig * 32767.0), -32767, 32767).astype("<i2")
    return pcm_i16.tobytes()


class DeterministicIVCImagePipeline:
    def __init__(self, model_id: str) -> None:
        self.model_id = model_id
        self.supports_edits = True
        self.supports_face_detailer = True
        self.supports_loras = True
        self.default_steps = 4
        self.max_steps = 50
        self.default_width = 256
        self.default_height = 256

    def generate(self, params: ImageGenerationParams, cancel_event: threading.Event) -> list[Image.Image]:
        seed_val = 0 if params.seed is None else int(params.seed)
        order_ctx = current_ivc_order_context()
        tamper_step = 1 if "TAMPER_STEP_1" in params.prompt else -1
        omit_loras = "TAMPER_OMIT_LORAS" in params.prompt
        order_loras = [
            {"sha256": it.sha256, "scale_milli": int(round(it.weight * 1000.0))}
            for it in params.resolved_loras
        ]
        lora_sig = ",".join(f"{it['sha256']}:{it['scale_milli']}" for it in order_loras)
        shape = (1, 4, params.height // 8, params.width // 8)
        eff_steps = int(params.steps)
        guidance_val = float(getattr(params, "guidance_scale", None) or 3.5)

        if order_ctx is not None and order_ctx.capture_commitment:
            if params.mask is not None:
                hook_mode = "inpaint"
                eff_req_strength = params.strength if params.strength is not None else 0.85
            elif params.image is not None:
                hook_mode = "img2img"
                eff_req_strength = params.strength if params.strength is not None else 0.75
            else:
                hook_mode = "txt2img"
                eff_req_strength = None
            req_params = build_image_request_params(
                mode=hook_mode,
                n=params.n,
                width=params.width,
                height=params.height,
                req_steps=params.steps,
                req_strength=eff_req_strength,
                max_steps=self.max_steps,
                guidance_scale=guidance_val,
                is_flux=True,
                face_detailer=False,
            )
            eff_steps = int(req_params["effective_steps"])
            trace = ImageCommitmentTrace(
                model_id=self.model_id,
                seed=order_ctx.seed,
                num_images=params.n,
                request_params=req_params,
            )
            if not omit_loras:
                trace.record_resolved_loras(params.resolved_loras)
            for img_i in range(params.n):
                for s_idx in range(eff_steps):
                    if s_idx == tamper_step:
                        raw = np.full(math.prod(shape), 0x3E80, dtype="<u2").tobytes()
                    else:
                        raw = deterministic_test_reference_step_bytes(
                            seed=int(order_ctx.seed) & 0x7FFFFFFFFFFFFFFF,
                            model_number="M13",
                            image_or_clause_idx=img_i,
                            step_idx=s_idx,
                            shape=shape,
                            dtype_name="bfloat16",
                            order_loras=order_loras,
                            stage_tag="main",
                        )
                    trace.record_main_step_bytes(
                        image_idx=img_i,
                        shape=shape,
                        dtype="bfloat16",
                        raw_bytes=raw,
                    )
            attach_image_trace_to_order_context(order_ctx, trace)
            if omit_loras:
                order_ctx.extra_meta["loras"] = []
                order_ctx.extra_meta["loras_commitment_sha256"] = canonical_loras_commitment_sha256([])

        images: list[Image.Image] = []
        for img_i in range(params.n):
            digest = hashlib.sha256(
                f"img:{self.model_id}:{clean_prompt_text(params.prompt)}:{seed_val}:{img_i}:{params.width}x{params.height}:{lora_sig}".encode("utf-8")
            ).digest()
            arr = np.zeros((params.height, params.width, 3), dtype=np.uint8)
            arr[:, :, 0] = digest[0]
            arr[:, :, 1] = digest[1]
            arr[:, :, 2] = (digest[2] + img_i * 37) & 0xFF
            images.append(Image.fromarray(arr, mode="RGB"))
        return images

    def close(self) -> None:
        return None


class DeterministicIVCPiperEngine:
    def __init__(self, model_id: str = "piper-en-lessac") -> None:
        self.model_id = model_id
        self.sample_rate = 22050

    def synthesize_stream(
        self,
        text: str,
        voice: str,
        speed: float,
        cancel_event: threading.Event,
    ) -> Iterator[AudioChunk]:
        order_ctx = current_ivc_order_context()
        seed_val = int(order_ctx.seed) & 0x7FFFFFFFFFFFFFFF if order_ctx is not None else 0
        committed_frames = 40
        hop = 256
        n_samples = committed_frames * hop
        pcm = synthesize_speech_harmonic_pcm(self.sample_rate, n_samples, voiced_frames_20ms=21)

        phoneme_ids = [1, 14, 27, 39, 2]
        dur_list = [8, 8, 8, 8, 8]
        log_w_bytes = deterministic_test_reference_step_bytes(
            seed=seed_val,
            model_number="M16",
            image_or_clause_idx=0,
            step_idx=0,
            shape=[len(phoneme_ids)],
            dtype_name="float32",
            stage_tag="piper_logw",
        )
        if "TAMPER_PIPER_CLAUSE" in text:
            lw_arr = np.frombuffer(log_w_bytes, dtype="<f4").copy()
            lw_arr += np.float32(0.45)
            log_w_bytes = lw_arr.tobytes()

        if order_ctx is not None and order_ctx.capture_commitment:
            order_ctx.audio_leaf_layout = AUDIO_PIPER_LEAF_LAYOUT
            order_ctx.committed_units = committed_frames
            order_ctx.record_pcm_chunk(pcm)
            order_ctx.add_audio_typed_leaf("piper_logw", log_w_bytes)
            order_ctx.add_audio_typed_leaf("piper_clause_pcm", pcm)
            order_ctx.clauses.append(
                {
                    "clause_idx": 0,
                    "phoneme_ids": phoneme_ids,
                    "phoneme_len": len(phoneme_ids),
                    "committed_dur": dur_list,
                    "committed_frames": committed_frames,
                    "log_w_sha256": hashlib.sha256(log_w_bytes).hexdigest(),
                    "log_w_f32_z64": encode_z64(log_w_bytes),
                    "pcm_offset_bytes": 0,
                    "pcm_len_bytes": len(pcm),
                    "pcm_samples": n_samples,
                    "pcm_sha256": hashlib.sha256(pcm).hexdigest(),
                }
            )
        yield AudioChunk(samples=pcm, sample_rate=self.sample_rate)

    def close(self) -> None:
        return None


class DeterministicIVCFishGpuEngine:
    def __init__(self, model_id: str = "fish-speech-1.5") -> None:
        self.model_id = model_id
        self.sample_rate = 44100

    def synthesize_stream(
        self,
        text: str,
        voice: str,
        speed: float,
        cancel_event: threading.Event,
    ) -> Iterator[AudioChunk]:
        order_ctx = current_ivc_order_context()
        seed_val = int(order_ctx.seed) & 0x7FFFFFFFFFFFFFFF if order_ctx is not None else 0
        # Exercise real tts_gpu_worker.ivc_hooks Philox key derivation on the live order seed (M-9)!
        _k0, _k1 = gpu_ivc_hooks.philox_key(gpu_ivc_hooks.FISH_EXP_DOMAIN, seed_val)
        assert isinstance(_k0, int) and isinstance(_k1, int)
        emitted_frames = 8
        hop = 2048
        n_samples = emitted_frames * hop
        pcm = synthesize_speech_harmonic_pcm(self.sample_rate, n_samples, voiced_frames_20ms=16)

        prompt_arr = np.array([[11, 22, 33, 44]], dtype="<i8")
        prompt_bytes = prompt_arr.tobytes()
        raw_step_bytes = deterministic_test_reference_step_bytes(
            seed=seed_val,
            model_number="M17",
            image_or_clause_idx=0,
            step_idx=0,
            shape=[emitted_frames, 9],
            dtype_name="int64",
            stage_tag="fish_raw",
        )
        raw_step_arr = np.frombuffer(raw_step_bytes, dtype="<i8").reshape(emitted_frames, 9).copy()
        committed_arr = (raw_step_arr[:, 1:].T & 0x3FF).copy()
        if "TAMPER_AUDIO_CLAUSE" in text:
            raw_step_arr[0, 1] ^= 0x1FF
            committed_arr[0, 0] ^= 0x1FF
            raw_step_bytes = raw_step_arr.tobytes()
        committed_bytes = committed_arr.tobytes()

        if order_ctx is not None and order_ctx.capture_commitment:
            order_ctx.audio_leaf_layout = gpu_ivc_hooks.AUDIO_FISH_LEAF_LAYOUT
            assert order_ctx.audio_leaf_layout == AUDIO_FISH_LEAF_LAYOUT
            order_ctx.committed_units = emitted_frames
            order_ctx.record_pcm_chunk(pcm)
            order_ctx.add_audio_typed_leaf("fish_raw_tokens", raw_step_bytes)
            order_ctx.clauses.append(
                {
                    "subchunk_idx": 0,
                    "prompt_len": 4,
                    "prompt_sha256": hashlib.sha256(prompt_bytes).hexdigest(),
                    "prompt_tokens_shape": [1, 4],
                    "prompt_tokens_dtype": "int64",
                    "prompt_tokens_z64": encode_z64(prompt_bytes),
                    "emitted_frames": emitted_frames,
                    "codes_sha256": hashlib.sha256(committed_bytes).hexdigest(),
                    "committed_tokens_shape": [8, emitted_frames],
                    "committed_tokens_dtype": "int64",
                    "committed_tokens_z64": encode_z64(committed_bytes),
                    "steps_executed": emitted_frames,
                    "raw_step_tokens_sha256": hashlib.sha256(raw_step_bytes).hexdigest(),
                    "raw_step_tokens_shape": [emitted_frames, 9],
                    "raw_step_tokens_dtype": "int64",
                    "raw_step_tokens_z64": encode_z64(raw_step_bytes),
                    "top_p": 0.7,
                    "temperature": 0.7,
                    "repetition_penalty": 1.2,
                }
            )
        yield AudioChunk(samples=pcm, sample_rate=self.sample_rate)

    def close(self) -> None:
        return None


def main() -> None:
    mode = sys.argv[1]
    port = int(sys.argv[2])
    lora_cat_path = sys.argv[3]
    sweep_sec = float(sys.argv[4])
    log = configure_logging("WARNING", logger_name=f"mm7.test.{mode}")
    sup = WorkerSupervisor(max_concurrency=4, max_queue_depth=8, hang_timeout_sec=60.0, logger=log)

    if mode == "image":
        lora_reg = LoraRegistry.from_catalog(load_lora_catalog(Path(lora_cat_path)))
        app = create_image_app(
            pipelines={
                "flux-dev-fp8": DeterministicIVCImagePipeline("flux-dev-fp8"),
            },
            supervisor=sup,
            lora_registry=lora_reg,
            auth_verifier=BearerAuthVerifier(keys=None),
            require_auth=False,
            healthz_require_auth=False,
            output_format="png",
            ivc_stage_sweep_interval_sec=sweep_sec,
            logger=log,
        )
    elif mode == "piper":
        piper_onnx = os.environ.get("MM7_PIPER_MODEL_PATH", "").strip()
        if piper_onnx and Path(piper_onnx).is_file():
            from tts_cpu_worker.engines import PiperOnnxEngine
            piper_eng = PiperOnnxEngine(model_id="piper-en-lessac", model_path=Path(piper_onnx))
        else:
            piper_eng = DeterministicIVCPiperEngine("piper-en-lessac")
        cfg = WorkerConfig(
            worker_name="tts-cpu-piper",
            host="127.0.0.1",
            port=port,
            log_level="WARNING",
            healthz_require_auth=False,
            zdr_tmpfs_dir="/tmp",
            zdr_require_tmpfs=False,
            request_timeout_sec=30.0,
            hang_timeout_sec=60.0,
            card=CardConfig(card_id="cpu-0", device="cpu", max_concurrency=4, max_queue_depth=8),
            models=[
                ModelEntry(
                    model_id="piper-en-lessac",
                    modality="audio_tts",
                    backend="piper_onnx",
                    weights_path="/tmp",
                    voices={"en_US-lessac-medium": "en_US-lessac-medium.onnx"},
                ),
                ModelEntry(
                    model_id="kokoro-82m",
                    modality="audio_tts",
                    backend="kokoro_onnx",
                    weights_path="/tmp",
                    voices={"af_heart": "af_heart.bin"},
                ),
            ],
        )
        reg = TtsEngineRegistry(
            {
                "piper-en-lessac": piper_eng,
                "kokoro-82m": DeterministicIVCPiperEngine("kokoro-82m"),
            }
        )
        app = create_tts_app(
            config=cfg,
            supervisor=sup,
            registry=reg,
            auth_verifier=BearerAuthVerifier(keys="mm7-test-bearer"),
            logger=log,
            manage_lifecycle=True,
            ivc_stage_sweep_interval_sec=sweep_sec,
        )
    elif mode == "tts_gpu":
        gpu_card = CardConfig(card_id="image-pool-gpu-0", device="cuda:0", max_concurrency=2, max_queue_depth=4)
        validate_image_pool_gpu_isolation(gpu_card)
        cfg = WorkerConfig(
            worker_name="tts-gpu-worker",
            host="127.0.0.1",
            port=port,
            log_level="WARNING",
            healthz_require_auth=False,
            zdr_tmpfs_dir="/tmp",
            zdr_require_tmpfs=False,
            request_timeout_sec=30.0,
            hang_timeout_sec=60.0,
            card=gpu_card,
            models=[
                ModelEntry(
                    model_id="fish-speech-1.5",
                    modality="audio_tts",
                    backend="fish_speech",
                    weights_path="/tmp",
                    voices={"fish_female_01": "fish_female_01.wav"},
                ),
            ],
        )
        reg = GpuTtsEngineRegistry({"fish-speech-1.5": DeterministicIVCFishGpuEngine("fish-speech-1.5")})
        app = create_gpu_backed_tts_app(
            config=cfg,
            supervisor=sup,
            registry=reg,
            auth_verifier=BearerAuthVerifier(keys="mm7-test-bearer"),
            logger=log,
            manage_lifecycle=True,
            ivc_stage_sweep_interval_sec=sweep_sec,
        )
    else:
        raise SystemExit(f"unknown mode {mode}")

    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
`

func startRealMM7UvicornProcess(
	t *testing.T,
	pythonBin, workerSrc, ivcRoot, scriptPath, mode string,
	port int,
	stageDir, loraCatalogPath string,
	ttlSec, sweepSec float64,
	bearerToken string,
) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(
		ctx,
		pythonBin,
		scriptPath,
		mode,
		strconv.Itoa(port),
		loraCatalogPath,
		fmt.Sprintf("%.3f", sweepSec),
	)
	cmd.Env = envWithPythonPath(
		os.Environ(),
		workerSrc+string(os.PathListSeparator)+ivcRoot,
		"TRUEOPEN_IVC_STAGE_DIR="+stageDir,
		"TRUEOPEN_IVC_LOOPBACK_SECRET="+testMM7LoopbackSecret,
		fmt.Sprintf("TRUEOPEN_IVC_STAGE_TTL_SEC=%.3f", ttlSec),
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start uvicorn (%s): %v", mode, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		<-exited
	})

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	probeClient := &imgvid.MM7LoopbackClient{
		BaseURL:                        baseURL,
		Secret:                         testMM7LoopbackSecret,
		BearerToken:                    bearerToken,
		AllowInsecurePlainHTTPForTests: true,
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case wErr := <-exited:
			exited <- wErr
			t.Fatalf("uvicorn (%s) exited prematurely (%v); logs:\n%s", mode, wErr, outBuf.String())
		default:
		}
		if err := probeClient.Healthz(context.Background()); err == nil {
			return baseURL
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("uvicorn (%s) on %s failed to become ready within 15s; logs:\n%s", mode, baseURL, outBuf.String())
	return ""
}

func startRealMM7VerifierService(
	t *testing.T,
	ivcPy, ivcRoot, workerSrc, hubCfgPath, regDir, modelName string,
	port int,
	loraCatPath, voiceRefDir string,
) string {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	args := []string{
		"-m", "ivc_audio.mm7_verifier_service",
		"--reg", regDir,
		"--model", modelName,
		"--hub-audit-config", hubCfgPath,
		"--lora-catalog", loraCatPath,
		"--host", "127.0.0.1",
		"--port", strconv.Itoa(port),
	}
	if os.Getenv("MM7_VERIFIER_REAL_WEIGHTS") != "1" {
		args = append(args, "--test-recompute-backend", "deterministic_z64", "--skip-env-class-check-in-test")
	}
	cmd := exec.CommandContext(ctx, ivcPy, args...)
	cmd.Env = envWithPythonPath(
		os.Environ(),
		ivcRoot+string(os.PathListSeparator)+workerSrc,
		"TRUEOPEN_IVC_LOOPBACK_SECRET="+testMM7LoopbackSecret,
		"TRUEOPEN_VOICE_REF_DIR="+voiceRefDir,
	)
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Start(); err != nil {
		cancel()
		t.Fatalf("start mm7_verifier_service (%s): %v", modelName, err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		cancel()
		<-exited
	})

	baseURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	probe := &imgvid.MM7LoopbackClient{
		BaseURL:                        baseURL,
		Secret:                         testMM7LoopbackSecret,
		AllowInsecurePlainHTTPForTests: true,
	}
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case wErr := <-exited:
			exited <- wErr
			t.Fatalf("mm7_verifier_service (%s) exited prematurely (%v); logs:\n%s", modelName, wErr, outBuf.String())
		default:
		}
		req, _ := http.NewRequest(http.MethodGet, baseURL+"/healthz", nil)
		req.Header.Set(imgvid.HeaderMM7Token, testMM7LoopbackSecret)
		if resp, err := http.DefaultClient.Do(req); err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				_ = probe
				return baseURL
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("mm7_verifier_service (%s) on %s failed to become ready within 15s; logs:\n%s", modelName, baseURL, outBuf.String())
	return ""
}

func queryHostHardwareClassJSON(t *testing.T, ivcPy, ivcRoot string) json.RawMessage {
	t.Helper()
	cmd := exec.Command(
		ivcPy,
		"-c",
		"import json; from ivc_audio import mm7_verifiers; fn = getattr(mm7_verifiers, 'collect_hardware_class', None); d = dict(fn()) if callable(fn) else {'cpu_arch':'x86_64'}; d.pop('driver_version', None); print(json.dumps(d, sort_keys=True))",
	)
	cmd.Env = envWithPythonPath(os.Environ(), ivcRoot)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("query collect_hardware_class: %v (%s)", err, string(out))
	}
	canon, err := imgvid.CanonicalJSON(bytes.TrimSpace(out))
	if err != nil {
		return json.RawMessage(`{"cpu_arch":"x86_64"}`)
	}
	return canon
}

func writeVerifierServiceConfig(t *testing.T, regDir, serviceURL string) {
	t.Helper()
	cfgRaw, err := json.Marshal(map[string]any{
		"url":         serviceURL,
		"service_url": serviceURL,
		"base_url":    serviceURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(regDir, "verifier_service.json"), cfgRaw, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMM7LoopbackCrossProcessIntegration(t *testing.T) {
	workerPy, workerSrc, ivcPy, ivcRoot := locateMM7WorkerAndIVC(t)
	t.Setenv("PYTHONPATH", ivcRoot)
	t.Setenv("TRUEOPEN_IVC_LOOPBACK_SECRET", testMM7LoopbackSecret)

	ctx := context.Background()
	rootDir := t.TempDir()

	// 1. Prepare whitelisted LoRA .safetensors + lora_catalog.yaml + voice_ref_dir.
	loraRoot := filepath.Join(rootDir, "whitelisted-loras")
	if err := os.MkdirAll(loraRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	loraBytes, loraSHA := buildValidSafetensorsLoRA()
	if err := os.WriteFile(filepath.Join(loraRoot, "flux-style.safetensors"), loraBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	loraCatPath := filepath.Join(rootDir, "lora_catalog.yaml")
	loraCatYAML := fmt.Sprintf(
		"lora_root: %s\nloras:\n  - lora_id: flux-style\n    filename: flux-style.safetensors\n    sha256: %s\n    compatible_models: [\"flux-dev-fp8\"]\n    default_weight: 0.85\n    max_weight: 1.5\n",
		loraRoot, loraSHA,
	)
	if err := os.WriteFile(loraCatPath, []byte(loraCatYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	loraCatalog, err := imgvid.LoadMM7LoraCatalog(loraCatPath)
	if err != nil {
		t.Fatal(err)
	}
	voiceRefDir := filepath.Join(rootDir, "voice-refs")
	if err := os.MkdirAll(voiceRefDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(voiceRefDir, "fish_female_01.wav"), []byte("preset-ref"), 0o644); err != nil {
		t.Fatal(err)
	}

	// 2. Write the Python worker uvicorn harness (NO embedded checker stub and NO verifier monkeypatch!).
	runnerScript := filepath.Join(rootDir, "run_mm7_worker.py")
	if err := os.WriteFile(runnerScript, []byte(mm7WorkerRunnerPy), 0o600); err != nil {
		t.Fatal(err)
	}

	// 3. Load real calibrated verifier_internal_thresholds from <ivcRoot>/configs/mm7_v1_hub_model_audit_configs.json
	//    and build matching hub_audit_config.json + pinned IVC registry directories (R3-1.6, R3-9).
	srcHubCfgBytes, err := os.ReadFile(filepath.Join(ivcRoot, "configs", "mm7_v1_hub_model_audit_configs.json"))
	if err != nil {
		t.Fatalf("read mm7_v1_hub_model_audit_configs.json: %v", err)
	}
	var hubDoc map[string]any
	if err := json.Unmarshal(srcHubCfgBytes, &hubDoc); err != nil {
		t.Fatalf("parse mm7_v1_hub_model_audit_configs.json: %v", err)
	}
	hubModels, _ := hubDoc["models"].(map[string]any)
	m13Hub, _ := hubModels["M13"].(map[string]any)
	m16Hub, _ := hubModels["M16"].(map[string]any)
	m17Hub, _ := hubModels["M17"].(map[string]any)
	testLoraWhitelist := []map[string]any{
		{"lora_id": "flux-style", "sha256": loraSHA, "max_scale_milli": 1500},
	}
	m13Hub["registered_lora_whitelist"] = testLoraWhitelist
	m16Hub["registered_lora_whitelist"] = []any{}
	m17Hub["registered_lora_whitelist"] = []any{}

	hubCfgPath := filepath.Join(rootDir, "hub_audit_config.json")
	hubCfgOut, err := json.MarshalIndent(hubDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hubCfgPath, hubCfgOut, 0o600); err != nil {
		t.Fatal(err)
	}

	envClassRaw := queryHostHardwareClassJSON(t, ivcPy, ivcRoot)
	envClassID, err := imgvid.EnvClassID(envClassRaw)
	if err != nil {
		t.Fatal(err)
	}
	regDoc := map[string]any{
		"format":       "ivc-registry-1",
		"env_class_id": envClassID,
		"env_class":    json.RawMessage(envClassRaw),
		"verifier_internal_thresholds": map[string]any{
			"M13": m13Hub["verifier_internal_thresholds"],
			"M16": m16Hub["verifier_internal_thresholds"],
			"M17": m17Hub["verifier_internal_thresholds"],
		},
		"models": map[string]any{
			"flux-dev-fp8": map[string]any{
				"kind":                      "image",
				"worker_model":              "flux-dev-fp8",
				"model_number":              "M13",
				"calls_per_step":            1,
				"max_steps":                 50,
				"guidance_milli_min":        3500,
				"guidance_milli_max":        3500,
				"reference_roles":           []string{"image"},
				"registered_lora_whitelist": testLoraWhitelist,
				"specs": []map[string]any{
					{"width": 256, "height": 256, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 100, "references": 0, "loras": 0},
					{"width": 256, "height": 256, "frames": nil, "steps": 4, "batch_cap": 1, "work_units": 150, "references": 1, "loras": 1},
					{"width": 256, "height": 256, "frames": nil, "steps": 4, "batch_cap": 1, "n": 2, "work_units": 200, "references": 0, "loras": 0},
				},
				"order_input": map[string]any{
					"form":               "imgvid-ref-v1",
					"guidance_milli_min": 3500,
					"guidance_milli_max": 3500,
					"negative_prompt":    "any",
					"reference_roles":    []string{"image"},
					"reference":          map[string]any{"format": "png-rgb8", "width": 256, "height": 256, "max_bytes": 524288},
					"lora": map[string]any{
						"form":            "imgvid-lora-v1",
						"max_loras":       4,
						"scale_milli_min": 0,
						"scale_milli_max": 1500,
						"apply":           "peft",
						"file":            map[string]any{"format": "safetensors-lora-v1", "max_bytes": 10485760},
					},
				},
			},
			"piper-en-lessac": map[string]any{
				"kind":                      "speech",
				"worker_model":              "piper-en-lessac",
				"model_number":              "M16",
				"samples_per_frame":         256,
				"registered_lora_whitelist": []any{},
				"speech": map[string]any{
					"input":           "mm7-speech-v1",
					"speed_milli_min": 500,
					"speed_milli_max": 2000,
					"sample_rate":     22050,
					"channels":        1,
					"chunk_samples":   256,
					"voices":          []string{"en_US-lessac-medium"},
				},
				"order_input": map[string]any{
					"form":            "mm7-speech-v1",
					"voices":          []string{"en_US-lessac-medium"},
					"speed_milli_min": 500,
					"speed_milli_max": 2000,
					"allow_phonemes":  false,
					"allow_instruct":  false,
				},
				"specs": []map[string]any{
					{"max_units": 128, "max_frames": 4000, "work_units": 40},
				},
			},
			"fish-speech-1.5": map[string]any{
				"kind":                      "speech",
				"worker_model":              "fish-speech-1.5",
				"model_number":              "M17",
				"samples_per_frame":         2048,
				"registered_lora_whitelist": []any{},
				"speech": map[string]any{
					"input":              "mm7-tts-v1",
					"units":              "weighted-v1",
					"languages":          []string{"en", "zh"},
					"instruct_max_units": 0,
					"speed_milli_min":    1000,
					"speed_milli_max":    1000,
					"sample_rate":        44100,
					"channels":           1,
					"chunk_samples":      2048,
					"voices":             []string{"fish_female_01"},
				},
				"specs": []map[string]any{
					{"max_units": 128, "max_frames": 512, "work_units": 80},
				},
			},
			"kokoro-82m": map[string]any{
				"kind":              "speech",
				"samples_per_frame": 1,
				"speech": map[string]any{
					"input":           "mm7-tts-v1",
					"units":           "weighted-v1",
					"speed_milli_min": 1000,
					"speed_milli_max": 1000,
					"sample_rate":     22050,
					"channels":        1,
					"chunk_samples":   2000,
					"voices":          []string{"af_heart"},
				},
				"specs": []map[string]any{
					{"max_units": 128, "max_frames": 240000, "work_units": 50},
				},
			},
		},
	}
	regRawBytes, err := json.MarshalIndent(regDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	regSum := sha256.Sum256(regRawBytes)
	regSHA := hex.EncodeToString(regSum[:])

	imgRegDir := filepath.Join(rootDir, "reg-img")
	piperRegDir := filepath.Join(rootDir, "reg-piper")
	ttsRegDir := filepath.Join(rootDir, "reg-tts")
	for _, d := range []string{imgRegDir, piperRegDir, ttsRegDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "registry.json"), regRawBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, "registry.sha256"), []byte(regSHA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	registry, err := LoadDiffusionRegistry(filepath.Join(imgRegDir, "registry.json"), regSHA)
	if err != nil {
		t.Fatal(err)
	}
	regHashOf := func(entryName string) string {
		id, mErr := imgvid.ModelID(registry.EnvClassID, registry.Models[entryName])
		if mErr != nil {
			t.Fatal(mErr)
		}
		return id
	}
	fluxRegHash := regHashOf("flux-dev-fp8")
	piperRegHash := regHashOf("piper-en-lessac")
	fishRegHash := regHashOf("fish-speech-1.5")
	kokoroRegHash := regHashOf("kokoro-82m")

	// 4. Launch real Python worker uvicorn processes (image, piper M16, tts_gpu M17) AND
	//    real resident ivc_audio.mm7_verifier_service processes directly (zero monkeypatches)!
	imgStageDir := filepath.Join(rootDir, "stage-img")
	piperStageDir := filepath.Join(rootDir, "stage-piper")
	ttsStageDir := filepath.Join(rootDir, "stage-tts")
	for _, sd := range []string{imgStageDir, piperStageDir, ttsStageDir} {
		if err := os.MkdirAll(sd, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	imgURL := startRealMM7UvicornProcess(t, workerPy, workerSrc, ivcRoot, runnerScript, "image", freeLoopbackPort(t), imgStageDir, loraCatPath, 1.50, 0.05, "")
	piperURL := startRealMM7UvicornProcess(t, workerPy, workerSrc, ivcRoot, runnerScript, "piper", freeLoopbackPort(t), piperStageDir, loraCatPath, 30.0, 0.10, "mm7-test-bearer")
	ttsURL := startRealMM7UvicornProcess(t, workerPy, workerSrc, ivcRoot, runnerScript, "tts_gpu", freeLoopbackPort(t), ttsStageDir, loraCatPath, 30.0, 0.10, "mm7-test-bearer")

	imgVerifierURL := startRealMM7VerifierService(t, ivcPy, ivcRoot, workerSrc, hubCfgPath, imgRegDir, "flux-dev-fp8", freeLoopbackPort(t), loraCatPath, voiceRefDir)
	piperVerifierURL := startRealMM7VerifierService(t, ivcPy, ivcRoot, workerSrc, hubCfgPath, piperRegDir, "piper-en-lessac", freeLoopbackPort(t), loraCatPath, voiceRefDir)
	ttsVerifierURL := startRealMM7VerifierService(t, ivcPy, ivcRoot, workerSrc, hubCfgPath, ttsRegDir, "fish-speech-1.5", freeLoopbackPort(t), loraCatPath, voiceRefDir)
	writeVerifierServiceConfig(t, imgRegDir, imgVerifierURL)
	writeVerifierServiceConfig(t, piperRegDir, piperVerifierURL)
	writeVerifierServiceConfig(t, ttsRegDir, ttsVerifierURL)

	// 5. Build a unified Miner DiffusionWorker using ModelBaseURLs (R3-12 M-1) +
	//    Verifier StepComputer wired to the REAL `python -m ivc_audio.mm7_v1_cli`!
	chain := newMM7FakeV1Chain()
	imgClient := &imgvid.MM7LoopbackClient{
		BaseURL: imgURL,
		ModelBaseURLs: map[string]string{
			"flux-dev-fp8":    imgURL,
			"piper-en-lessac": piperURL,
			"kokoro-82m":      piperURL,
			"fish-speech-1.5": ttsURL,
		},
		Secret:                         testMM7LoopbackSecret,
		BearerToken:                    "mm7-test-bearer",
		LoraCatalog:                    loraCatalog,
		AllowTestRecomputeBackend:      true,
		AllowInsecurePlainHTTPForTests: true,
	}
	imgWorker, err := NewDiffusionWorker(DiffusionWorkerConfig{
		MM7Loopback: imgClient,
		Registry:    registry,
		StateDir:    filepath.Join(rootDir, "miner-unified-state"),
		Operator:    "trueopen1worker",
		Chain:       chain,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := imgWorker.Probe(ctx); err != nil {
		t.Fatalf("live unified worker authenticated Readyz Probe: %v", err)
	}
	ttsWorker := imgWorker

	checkerWorkDir := filepath.Join(rootDir, "verifier-work")
	imgChecker := imgvid.NewChecker(ivcPy, []string{"-m", "ivc_audio.mm7_v1_cli"}, imgRegDir, filepath.Join(checkerWorkDir, "img"))
	imgChecker.VoiceRefDir = voiceRefDir
	piperChecker := imgvid.NewChecker(ivcPy, []string{"-m", "ivc_audio.mm7_v1_cli"}, piperRegDir, filepath.Join(checkerWorkDir, "piper"))
	piperChecker.VoiceRefDir = voiceRefDir
	ttsChecker := imgvid.NewChecker(ivcPy, []string{"-m", "ivc_audio.mm7_v1_cli"}, ttsRegDir, filepath.Join(checkerWorkDir, "tts"))
	ttsChecker.VoiceRefDir = voiceRefDir
	panelStore := DiffusionPanelStore{Dir: filepath.Join(checkerWorkDir, "v1-material")}

	fluxModelIDHex := strings.Repeat("f1", 32)
	fishModelIDHex := strings.Repeat("f2", 32)
	piperModelIDHex := strings.Repeat("f3", 32)
	fluxModelIDBytes, _ := hex.DecodeString(fluxModelIDHex)
	fishModelIDBytes, _ := hex.DecodeString(fishModelIDHex)
	piperModelIDBytes, _ := hex.DecodeString(piperModelIDHex)

	makeProfileSnap := func(regHash, taskTypeStr string) chainclient.CurrentModelProfileSnapshot {
		var s chainclient.CurrentModelProfileSnapshot
		s.Profile.RuntimeClass = chainclient.RuntimeClassDiffusionStepSample
		s.Profile.TaskTypes = []string{taskTypeStr}
		s.Profile.VerificationProfile.EvidenceSchema.SchemaVersion = 1
		s.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
			EvidenceKind:            int32(nodewire.EvidenceKindWorkerAnchorOpening),
			CommitmentSchemaVersion: 3,
			MaxEncodedSizeBytes:     chainclient.NewUint64String(16 << 20),
			RegistrationHash:        regHash,
		}}
		return s
	}
	profileReader := mm7StaticProfileReader{
		profiles: map[string]chainclient.CurrentModelProfileSnapshot{
			fluxModelIDHex:  makeProfileSnap(fluxRegHash, "IMAGE_GENERATION"),
			piperModelIDHex: makeProfileSnap(piperRegHash, "SPEECH_GENERATION"),
			fishModelIDHex:  makeProfileSnap(fishRegHash, "SPEECH_GENERATION"),
		},
	}
	workUnitsByTask := map[[32]byte]uint64{}
	stepComputer := v1verify.StepComputer{
		Decide: func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			switch task.RegistrationHash {
			case piperRegHash:
				return imgvid.Decide(ctx, task, registry, m, panelStore, piperChecker)
			case fishRegHash:
				return imgvid.Decide(ctx, task, registry, m, panelStore, ttsChecker)
			default:
				return imgvid.Decide(ctx, task, registry, m, panelStore, imgChecker)
			}
		},
		Profiles: profileReader,
		Extra:    WrapWithLocalLoraMaterial(nil, "", loraCatalog),
		WorkUnits: func(_ context.Context, id [32]byte) (uint64, error) {
			w, ok := workUnitsByTask[id]
			if !ok {
				return 0, fmt.Errorf("missing work units for %x", id)
			}
			return w, nil
		},
	}

	stepSeed := sha256.Sum256([]byte("mm7-rework3-step-seed"))

	verifySampledBundle := func(
		t *testing.T,
		srcWorker *DiffusionWorker,
		stageDirPath, stageSuffix string,
		taskID [32]byte,
		inputBytes []byte,
		delivery worker.DiffusionDelivery,
		taskType sharedv1.TaskType,
		modelIDBytes []byte,
		orderWorkUnits uint64,
		receiptUnits uint64,
	) v1verify.Sample {
		t.Helper()
		workUnitsByTask[taskID] = orderWorkUnits
		taskIDHex := hex.EncodeToString(taskID[:])
		if err := srcWorker.PinMM7Stage(ctx, taskIDHex); err != nil {
			t.Fatalf("PinMM7Stage on sampling: %v", err)
		}

		st, sErr := store.Open(ctx, filepath.Join(t.TempDir(), "store"))
		if sErr != nil {
			t.Fatal(sErr)
		}
		defer st.Close()
		ev, eErr := evidence.NewStore(filepath.Join(t.TempDir(), "artifacts"), &evidence.LayoutStoreIndex{Store: st})
		if eErr != nil {
			t.Fatal(eErr)
		}
		taskHash := layout.StoredHash(codec.HashBytes([]byte("task-hash-" + taskIDHex)))
		if err := layout.InferAssignmentBatch(ctx, st, taskHash,
			layout.TaskRecord{AcceptedInputHash: layout.StoredHash(codec.HashBytes(inputBytes)), BuilderOperatorAddress: "trueopen1builder"},
			layout.InferRecord{TaskID: taskIDHex, Stage: layout.StageSucceeded, OutputDigest: layout.StoredHash(codec.HashBytes(delivery.File))},
		); err != nil {
			t.Fatal(err)
		}

		src := auditMaterialSource{evidence: ev, store: st, diffusion: srcWorker}
		beforeStateFiles := listFiles(t, srcWorker.cfg.StateDir)
		bundle, bErr := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
		if bErr != nil {
			t.Fatalf("auditMaterialSource.Bundle first call: %v", bErr)
		}
		afterStateFiles := listFiles(t, srcWorker.cfg.StateDir)
		if strings.Join(beforeStateFiles, ",") != strings.Join(afterStateFiles, ",") {
			t.Fatalf("MM7 bundle build wrote plaintext to StateDir: %v -> %v", beforeStateFiles, afterStateFiles)
		}

		// Two-phase stage IPC verification (R2 A7): after first GET, the staged file
		// AND .pin MUST still exist on the worker so a failed PreparePhase can retry GET!
		stagedPath := filepath.Join(stageDirPath, taskIDHex+stageSuffix)
		pinPath := stagedPath + ".pin"
		if _, err := os.Stat(stagedPath); err != nil {
			t.Fatalf("two-phase GET unlinked %s prematurely before KeyStore seal: %v", stagedPath, err)
		}
		if _, err := os.Stat(pinPath); err != nil {
			t.Fatalf("two-phase GET unlinked %s prematurely before KeyStore seal: %v", pinPath, err)
		}
		bundle2, bErr2 := src.Bundle(ctx, auditmat.TaskRef{TaskID: taskID})
		if bErr2 != nil {
			t.Fatalf("second non-destructive GET via Bundle() failed: %v", bErr2)
		}
		open1, _ := bundle.Get(AuditMaterialOpeningName)
		open2, _ := bundle2.Get(AuditMaterialOpeningName)
		if !bytes.Equal(open1, open2) {
			t.Fatal("second non-destructive GET returned different opening bytes")
		}
		if uint64(len(open1)) != delivery.OpeningSizeBytes {
			t.Fatalf("OpeningSizeBytes=%d != exact staged opening len=%d", delivery.OpeningSizeBytes, len(open1))
		}
		bundle2.Zero()

		packed, pErr := auditmaterial.Pack(bundle)
		bundle.Zero()
		if pErr != nil {
			t.Fatalf("auditmaterial.Pack: %v", pErr)
		}
		key, kErr := auditmaterial.NewKey()
		if kErr != nil {
			t.Fatal(kErr)
		}
		defer key.Zero()
		envelope, eErr := auditmaterial.Seal("trueopen-devnet-1", taskID, key, packed)
		auditmaterial.ZeroBytes(packed)
		if eErr != nil {
			t.Fatalf("auditmaterial.Seal: %v", eErr)
		}
		// Simulate KeyStore PreparePhase completion -> OnMaterialSealed drops Go RAM cache
		// while keeping the worker's host-tmpfs stage intact until audit conclusion (R3-7)!
		src.OnMaterialSealed(ctx, auditmat.TaskRef{TaskID: taskID})
		if _, err := os.Stat(stagedPath); err != nil {
			t.Fatalf("expected %s to remain staged on host tmpfs until audit conclusion (R3-7), err=%v", stagedPath, err)
		}

		envHash := sha256.Sum256(envelope)
		fp := auditmaterial.Fingerprint("trueopen-devnet-1", taskID, key)
		inHash := sha256.Sum256(inputBytes)
		outHash := sha256.Sum256(delivery.File)

		lock := &taskv1.MaterialLockState{
			SizeBytes:      uint64(len(envelope)),
			BundleHash:     envHash[:],
			KeyFingerprint: fp[:],
		}
		facts := v1verify.Facts{
			TaskType:          taskType,
			AcceptedTaskHash:  taskHash[:],
			AcceptedInputHash: inHash[:],
			ModelID:           modelIDBytes,
			ProfileVersion:    1,
			Receipt: &taskv1.InferReceiptState{
				WinnerWorker:           "trueopen1worker",
				OutputHash:             outHash[:],
				OutputSizeBytes:        uint64(len(delivery.File)),
				GeneratedTokenCount:    receiptUnits,
				GenerationParamsDigest: bytes.Repeat([]byte{0x44}, 32),
				RequiredEvidenceCommitments: []*taskv1.EvidenceCommitmentV1{{
					EvidenceKind:       sharedv1.EvidenceKind_EVIDENCE_KIND_WORKER_ANCHOR_OPENING,
					EvidenceHashOrRoot: delivery.AnchorRoot[:],
					EncodedSizeBytes:   delivery.OpeningSizeBytes,
				}},
			},
		}
		checkedBundle, cErr := v1verify.CheckMaterial("trueopen-devnet-1", taskID, lock, facts, v1verify.Download{
			Envelope: envelope,
			Key:      key,
		}, 1<<28)
		if cErr != nil {
			t.Fatalf("v1verify.CheckMaterial: %v", cErr)
		}
		defer checkedBundle.Zero()

		view := &taskv1.V1AuditMaterialViewV1{
			TaskId:       taskID[:],
			AuditKnown:   true,
			Sampled:      true,
			DrawHeight:   105,
			AnchorHeight: 100,
			Worker:       "trueopen1worker",
			Panel: &taskv1.V1PanelAssignmentState{
				StepSeed: stepSeed[:],
				Judge: &taskv1.V1JudgeSnapshotV1{
					StepPassMaxFp_1E6:       []uint32{500_000, 500_000},
					StepHardRejectMinFp_1E6: []uint32{1_000_000, 1_000_000},
				},
			},
		}
		sample, compErr := stepComputer.Compute(ctx, v1verify.ComputeInput{
			ChainID:  "trueopen-devnet-1",
			TaskID:   taskID,
			Verifier: "trueopen1verifier",
			Facts:    facts,
			View:     view,
			Bundle:   checkedBundle,
		})
		if compErr != nil {
			t.Fatalf("v1verify.StepComputer.Compute: %v", compErr)
		}
		return sample
	}

	// =========================================================================
	// CASE A: Sampled Image Edits + Whitelisted LoRA (n=1) AND Multi-Image (n=2)
	//         -> .pin survives TTL sweep -> non-destructive GET x2 -> DELETE on seal
	//         -> real mm7_v1_cli + resident mm7_verifier_service StepSlots [0, 0] PASS
	// =========================================================================
	t.Run("SampledImageEditsLora_And_MultiImageN2_TwoPhaseStage_RealVerifierPass", func(t *testing.T) {
		taskID := sha256.Sum256([]byte("mm7-r3-image-edits-lora-sampled"))
		taskIDHex := hex.EncodeToString(taskID[:])
		refB64 := base64.StdEncoding.EncodeToString(buildCanonicalRGB8PNG(256, 256))
		orderInput := []byte(fmt.Sprintf(
			`{"prompt":"cyberpunk city skyline","negative_prompt":"blur","seed":"20261215","guidance_milli":3500,"reference_images":[%q],"loras":[{"sha256":%q,"scale_milli":850}]}`,
			refB64, loraSHA,
		))
		if err := imgWorker.CheckInput(ctx, fluxRegHash, 150, 5, taskIDHex, orderInput); err != nil {
			t.Fatalf("CheckInput (edits+LoRA): %v", err)
		}
		dTask := worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("12", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 150},
			},
		}
		delivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, dTask)
		if err != nil {
			t.Fatalf("GenerateDiffusion: %v", err)
		}
		stagedPath := filepath.Join(imgStageDir, taskIDHex+".ivo.json")
		stat, err := os.Stat(stagedPath)
		if err != nil {
			t.Fatalf("expected staged .ivo.json: %v", err)
		}
		if delivery.OpeningSizeBytes != uint64(stat.Size()) {
			t.Fatalf("OpeningSizeBytes=%d != staged file size %d", delivery.OpeningSizeBytes, stat.Size())
		}
		if err := imgWorker.PinMM7Stage(ctx, taskIDHex); err != nil {
			t.Fatalf("PinMM7Stage: %v", err)
		}
		time.Sleep(1850 * time.Millisecond)
		if _, err := os.Stat(stagedPath); err != nil {
			t.Fatalf("pinned .ivo.json was evicted by background TTL sweeper: %v", err)
		}

		sample := verifySampledBundle(
			t, imgWorker, imgStageDir, ".ivo.json", taskID, orderInput, delivery,
			sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, fluxModelIDBytes, 150, 150,
		)
		if len(sample.PrimaryMetrics) != 2 || sample.PrimaryMetrics[0] != v1verify.StepSlotPass || sample.PrimaryMetrics[1] != v1verify.StepSlotPass {
			t.Fatalf("expected StepSlots [0, 0] PASS, got %+v", sample.PrimaryMetrics)
		}

		// R3-10 (H-6): Production cross-process fake AnchorRoot check — replace task.root
		// (EvidenceHashOrRoot) with a fake 32-byte root on a real valid opening + PNG, and
		// verify the real Python resident verifier service rejects it!
		fakeRootDeliv := delivery
		fakeRootDeliv.AnchorRoot = [32]byte{0x99, 0x88, 0x77, 0x66}
		fakeRootSample := verifySampledBundle(
			t, imgWorker, imgStageDir, ".ivo.json", taskID, orderInput, fakeRootDeliv,
			sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, fluxModelIDBytes, 150, 150,
		)
		if len(fakeRootSample.PrimaryMetrics) != 2 || fakeRootSample.PrimaryMetrics[0] != v1verify.StepSlotReject || fakeRootSample.PrimaryMetrics[1] != v1verify.StepSlotReject {
			t.Fatalf("R3-10: expected fake AnchorRoot to be HARD_REJECTED [1000000, 1000000] by real Python verifier service, got %+v", fakeRootSample.PrimaryMetrics)
		}

		imgWorker.OnV1AuditMaterialDone(ctx, taskIDHex)
		if _, err := imgClient.ReadStage(ctx, taskIDHex, delivery.OpeningHash); err == nil {
			t.Fatal("GET after explicit OnV1AuditMaterialDone DELETE must return 404")
		}

		// Also verify multi-image n=2 (W=200) end-to-end through real mm7_v1_cli + mm7_verifier_service!
		n2ID := sha256.Sum256([]byte("mm7-r3-multi-image-n2"))
		n2Hex := hex.EncodeToString(n2ID[:])
		n2Input := []byte(`{"prompt":"twin lighthouses at dawn","negative_prompt":"","seed":"8888","guidance_milli":3500,"reference_images":[],"loras":[]}`)
		n2Delivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    n2Hex,
			SessionID: strings.Repeat("23", 32),
			Input:     n2Input,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 200},
			},
		})
		if err != nil {
			t.Fatalf("GenerateDiffusion n=2: %v", err)
		}
		if pngs, uErr := imgvid.UnpackMM7MultiPNG(n2Delivery.File, 2); uErr != nil || len(pngs) != 2 {
			t.Fatalf("expected canonical multi_png.v1 with 2 PNGs, err=%v", uErr)
		}
		n2Sample := verifySampledBundle(
			t, imgWorker, imgStageDir, ".ivo.json", n2ID, n2Input, n2Delivery,
			sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, fluxModelIDBytes, 200, 200,
		)
		if len(n2Sample.PrimaryMetrics) != 2 || n2Sample.PrimaryMetrics[0] != v1verify.StepSlotPass || n2Sample.PrimaryMetrics[1] != v1verify.StepSlotPass {
			t.Fatalf("expected n=2 StepSlots [0, 0] PASS, got %+v", n2Sample.PrimaryMetrics)
		}
		imgWorker.OnV1AuditMaterialDone(ctx, n2Hex)
	})

	// =========================================================================
	// CASE B: Tampered Denoiser Step AND Omitted LoRA Commitment (R3-4.1: worker
	//         commits [] for a LoRA order) -> real verifier HARD_REJECT (1_000_000)
	// =========================================================================
	t.Run("SampledImage_TamperedStep_And_OmittedLora_RealVerifierHardReject", func(t *testing.T) {
		var taskID [32]byte
		for nonce := 0; nonce < 256; nonce++ {
			cand := sha256.Sum256([]byte(fmt.Sprintf("mm7-tampered-image-%d", nonce)))
			pos, pErr := v1verify.StepPositions(stepSeed[:], cand)
			if pErr != nil {
				t.Fatal(pErr)
			}
			sampled, sErr := imgvid.SampleFromRaw(pos, 4)
			if sErr != nil {
				t.Fatal(sErr)
			}
			if sampled[0] == 1 || sampled[1] == 1 {
				taskID = cand
				break
			}
		}
		if taskID == ([32]byte{}) {
			t.Fatal("failed to find taskID sampling step 1")
		}
		taskIDHex := hex.EncodeToString(taskID[:])
		orderInput := []byte(`{"prompt":"sunset beach TAMPER_STEP_1","negative_prompt":"","seed":"777","guidance_milli":3500,"reference_images":[],"loras":[]}`)
		delivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("34", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
			},
		})
		if err != nil {
			t.Fatalf("GenerateDiffusion tampered step: %v", err)
		}
		sample := verifySampledBundle(
			t, imgWorker, imgStageDir, ".ivo.json", taskID, orderInput, delivery,
			sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, fluxModelIDBytes, 100, 100,
		)
		if len(sample.PrimaryMetrics) != 2 || (sample.PrimaryMetrics[0] != v1verify.StepSlotReject && sample.PrimaryMetrics[1] != v1verify.StepSlotReject) {
			t.Fatalf("expected StepSlotReject (1_000_000) on tampered step, got %+v", sample.PrimaryMetrics)
		}
		imgWorker.OnV1AuditMaterialDone(ctx, taskIDHex)

		// R3-4.1: worker commits [] for a LoRA order -> HARD_REJECT [1_000_000, 1_000_000]!
		loraFailID := sha256.Sum256([]byte("mm7-r3-omit-lora-order"))
		loraFailHex := hex.EncodeToString(loraFailID[:])
		refB64 := base64.StdEncoding.EncodeToString(buildCanonicalRGB8PNG(256, 256))
		loraFailInput := []byte(fmt.Sprintf(
			`{"prompt":"portrait TAMPER_OMIT_LORAS","negative_prompt":"","seed":"123","guidance_milli":3500,"reference_images":[%q],"loras":[{"sha256":%q,"scale_milli":850}]}`,
			refB64, loraSHA,
		))
		loraFailDelivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    loraFailHex,
			SessionID: strings.Repeat("45", 32),
			Input:     loraFailInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 150},
			},
		})
		if err != nil {
			t.Fatalf("GenerateDiffusion omitted lora: %v", err)
		}
		loraFailSample := verifySampledBundle(
			t, imgWorker, imgStageDir, ".ivo.json", loraFailID, loraFailInput, loraFailDelivery,
			sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, fluxModelIDBytes, 150, 150,
		)
		if len(loraFailSample.PrimaryMetrics) != 2 || loraFailSample.PrimaryMetrics[0] != v1verify.StepSlotReject || loraFailSample.PrimaryMetrics[1] != v1verify.StepSlotReject {
			t.Fatalf("expected [1000000, 1000000] HARD_REJECT when worker commits [] for LoRA order, got %+v", loraFailSample.PrimaryMetrics)
		}
		imgWorker.OnV1AuditMaterialDone(ctx, loraFailHex)
	})

	// =========================================================================
	// CASE C: Sampled Real Piper M16 (22.05 kHz WAV + mm7-audio-piper-v2) AND
	//         GPU TTS M17 (fish-speech-1.5, 44.1 kHz WAV + mm7-audio-fish-v2) (M-9)
	// =========================================================================
	t.Run("SampledSpeechGeneration_WorkUnitsAndRealVerifierVerdicts", func(t *testing.T) {
		piperTaskID := sha256.Sum256([]byte("mm7-speech-piper-m16-pass"))
		piperTaskHex := hex.EncodeToString(piperTaskID[:])
		piperInput := []byte(`{"text":"Verifiable CPU Piper ONNX speech synthesis.","voice":"en_US-lessac-medium","speed_milli":1000,"seed":"7001"}`)
		if err := ttsWorker.CheckInput(ctx, piperRegHash, 40, 8, piperTaskHex, piperInput); err != nil {
			t.Fatalf("Piper M16 CheckInput: %v", err)
		}
		piperDelivery, err := ttsWorker.Generator(piperRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    piperTaskHex,
			SessionID: strings.Repeat("51", 32),
			Input:     piperInput,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 40},
			},
		})
		if err != nil {
			t.Fatalf("Piper M16 GenerateDiffusion: %v", err)
		}
		piperSample := verifySampledBundle(
			t, ttsWorker, piperStageDir, ".avo.json", piperTaskID, piperInput, piperDelivery,
			sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, piperModelIDBytes, 40, piperDelivery.MeasuredAudioDurationMS,
		)
		if len(piperSample.PrimaryMetrics) != 2 || piperSample.PrimaryMetrics[0] != v1verify.StepSlotPass || piperSample.PrimaryMetrics[1] != v1verify.StepSlotPass {
			t.Fatalf("expected Piper M16 StepSlots [0, 0] PASS, got %+v", piperSample.PrimaryMetrics)
		}
		ttsWorker.OnV1AuditMaterialDone(ctx, piperTaskHex)

		taskID := sha256.Sum256([]byte("mm7-speech-fish-sampled-pass"))
		taskIDHex := hex.EncodeToString(taskID[:])
		orderInput := []byte(`{"text":"TrueOpen verifiable multimodal speech synthesis.","language":"en","voice":"fish_female_01","speed_milli":1000,"seed":"9001"}`)
		if err := ttsWorker.CheckInput(ctx, fishRegHash, 80, 8, taskIDHex, orderInput); err != nil {
			t.Fatalf("TTS CheckInput: %v", err)
		}
		delivery, err := ttsWorker.Generator(fishRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("56", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 80},
			},
		})
		if err != nil {
			t.Fatalf("TTS GenerateDiffusion: %v", err)
		}
		if delivery.MeasuredAudioDurationMS == 0 {
			t.Fatal("expected positive MeasuredAudioDurationMS on V1 speech WAV delivery")
		}
		sample := verifySampledBundle(
			t, ttsWorker, ttsStageDir, ".avo.json", taskID, orderInput, delivery,
			sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, fishModelIDBytes, 80, delivery.MeasuredAudioDurationMS,
		)
		if len(sample.PrimaryMetrics) != 2 || sample.PrimaryMetrics[0] != v1verify.StepSlotPass || sample.PrimaryMetrics[1] != v1verify.StepSlotPass {
			t.Fatalf("expected speech StepSlots [0, 0] PASS, got %+v", sample.PrimaryMetrics)
		}
		if sample.VerifiedBillingUnits != delivery.MeasuredAudioDurationMS {
			t.Fatalf("VerifiedBillingUnits=%d, want %d", sample.VerifiedBillingUnits, delivery.MeasuredAudioDurationMS)
		}
		ttsWorker.OnV1AuditMaterialDone(ctx, taskIDHex)

		badTaskID := sha256.Sum256([]byte("mm7-speech-fish-sampled-reject"))
		badTaskIDHex := hex.EncodeToString(badTaskID[:])
		badInput := []byte(`{"text":"Hello world TAMPER_AUDIO_CLAUSE","language":"en","voice":"fish_female_01","speed_milli":1000,"seed":"9002"}`)
		badDelivery, err := ttsWorker.Generator(fishRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    badTaskIDHex,
			SessionID: strings.Repeat("78", 32),
			Input:     badInput,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 80},
			},
		})
		if err != nil {
			t.Fatalf("tampered TTS GenerateDiffusion: %v", err)
		}
		badSample := verifySampledBundle(
			t, ttsWorker, ttsStageDir, ".avo.json", badTaskID, badInput, badDelivery,
			sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, fishModelIDBytes, 80, badDelivery.MeasuredAudioDurationMS,
		)
		if len(badSample.PrimaryMetrics) != 2 || badSample.PrimaryMetrics[0] != v1verify.StepSlotReject || badSample.PrimaryMetrics[1] != v1verify.StepSlotReject {
			t.Fatalf("expected speech StepSlots [1000000, 1000000] HARD_REJECT, got %+v", badSample.PrimaryMetrics)
		}
		ttsWorker.OnV1AuditMaterialDone(ctx, badTaskIDHex)
	})

	// =========================================================================
	// CASE D: Real mm7_v1_cli Service Down -> VERIFIER_FAIL & Model Mismatch -> Exit 2
	// =========================================================================
	t.Run("RealCLI_ServiceDownOutputsVerifierFail_And_WrongModelExits2", func(t *testing.T) {
		downRegDir := filepath.Join(rootDir, "reg-down")
		if err := os.MkdirAll(downRegDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(downRegDir, "registry.json"), regRawBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(downRegDir, "registry.sha256"), []byte(regSHA+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		writeVerifierServiceConfig(t, downRegDir, fmt.Sprintf("http://127.0.0.1:%d", freeLoopbackPort(t)))
		downChecker := imgvid.NewChecker(ivcPy, []string{"-m", "ivc_audio.mm7_v1_cli"}, downRegDir, filepath.Join(checkerWorkDir, "down"))
		reqID := strings.Repeat("aa", 32)
		downRes, err := downChecker.Verify(ctx, "flux-dev-fp8", imgvid.VerifyTask{
			Request:   imgvid.Request{Model: "flux-dev-fp8", Width: 256, Height: 256, Steps: 4, RequestID: reqID, Prompt: "down", Seed: 1, Guidance: 3.5},
			Root:      strings.Repeat("11", 32),
			Steps:     []uint64{0, 2},
			Positions: []uint64{0, 2},
			Label:     reqID,
		})
		if err != nil {
			t.Fatalf("service down must emit VERIFIER_FAIL JSON rather than usage crash: %v", err)
		}
		if downRes.Vote != "VERIFIER_FAIL" || downRes.Kind != "verifier" {
			t.Fatalf("expected VERIFIER_FAIL/verifier when resident service is down, got %+v", downRes)
		}

		// Asking image resident service for fish-speech-1.5 -> HTTP 421 -> exit 2 -> imgvid.ErrEnvMismatch!
		_, mismatchErr := imgChecker.Verify(ctx, "fish-speech-1.5", imgvid.VerifyTask{
			Request: imgvid.Request{
				Model: "fish-speech-1.5", RequestID: reqID, Seed: 1,
				Speech: &imgvid.SpeechRequest{Form: "mm7-tts-v1", MaxUnits: 128, Text: "hi", Language: "en", Voice: "fish_female_01", SpeedMilli: 1000},
			},
			Root:      strings.Repeat("22", 32),
			Positions: []uint64{1, 2},
			Label:     reqID,
		})
		if !errors.Is(mismatchErr, imgvid.ErrEnvMismatch) {
			t.Fatalf("expected ErrEnvMismatch (exit code 2) on wrong resident model, got %v", mismatchErr)
		}
	})

	// =========================================================================
	// CASE E: Unsampled V1 Draw Immediate DELETE + Background TTL Sweeper + Security Negatives
	// =========================================================================
	t.Run("UnsampledDraw_ImmediateDelete_Sweeper_And_NegativeSecurity", func(t *testing.T) {
		taskID := sha256.Sum256([]byte("mm7-unsampled-immediate-delete"))
		taskIDHex := hex.EncodeToString(taskID[:])
		orderInput := []byte(`{"prompt":"quiet forest stream","negative_prompt":"","seed":"1234","guidance_milli":3500,"reference_images":[],"loras":[]}`)
		delivery, err := imgWorker.Generator(fluxRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    taskIDHex,
			SessionID: strings.Repeat("9a", 32),
			Input:     orderInput,
			Generation: nodewire.GenerationContext{
				TaskType: 5,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 100},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		stagedPath := filepath.Join(imgStageDir, taskIDHex+".ivo.json")
		if _, err := os.Stat(stagedPath); err != nil {
			t.Fatalf("expected staged .ivo.json before draw: %v", err)
		}

		chain.setView(taskIDHex, &taskv1.V1AuditMaterialViewV1{
			TaskId:     taskID[:],
			AuditKnown: true,
			Sampled:    false,
			DrawHeight: 112,
			Worker:     "trueopen1worker",
		})
		if err := imgWorker.Step(ctx); err != nil {
			t.Fatalf("imgWorker.Step on unsampled draw: %v", err)
		}
		if _, err := os.Stat(stagedPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected staged .ivo.json deleted immediately on unsampled draw, err=%v", err)
		}
		_, getErr := imgClient.ReadStage(ctx, taskIDHex, delivery.OpeningHash)
		var svcErr *imgvid.ServiceError
		if !errors.As(getErr, &svcErr) || svcErr.Status != http.StatusNotFound {
			t.Fatalf("expected HTTP 404 after DELETE, got %v", getErr)
		}

		// R3-7(b) cross-process: Generate sends x-trueopen-ivc-pin: 1, so the stage
		// SURVIVES past the worker's 1.50s TTL until explicit DELETE; once .pin is
		// removed (unpinned backstop orphan), the sweeper cleans it!
		pinnedAfterTTLID := sha256.Sum256([]byte("mm7-pinned-at-gen-survives-ttl"))
		pinnedAfterTTLHex := hex.EncodeToString(pinnedAfterTTLID[:])
		if _, err := imgClient.Generate(ctx, registry, imgvid.Request{
			Model: "flux-dev-fp8", Width: 256, Height: 256, Steps: 4, RequestID: pinnedAfterTTLHex, Prompt: "survives-ttl", Seed: 55, Guidance: 3.5,
		}, imgvid.ImageGeneration, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		pinnedStagePath := filepath.Join(imgStageDir, pinnedAfterTTLHex+".ivo.json")
		time.Sleep(1850 * time.Millisecond)
		if _, err := os.Stat(pinnedStagePath); err != nil {
			t.Fatalf("R3-7(b): stage pinned at generation via x-trueopen-ivc-pin: 1 was evicted by TTL sweeper: %v", err)
		}
		// Unpin to simulate backstop unpinned orphan -> sweeper cleans it on next tick.
		_ = os.Remove(pinnedStagePath + ".pin")
		_ = os.Remove(filepath.Join(imgStageDir, pinnedAfterTTLHex+".pin"))
		time.Sleep(350 * time.Millisecond)
		if _, err := os.Stat(pinnedStagePath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected background sweeper to clean unpinned backstop orphan after TTL, err=%v", err)
		}

		reqID := strings.Repeat("ef", 32)
		req := imgvid.Request{
			Model: "flux-dev-fp8", Width: 256, Height: 256, Steps: 4, RequestID: reqID, Prompt: "sec-test", Seed: 11, Guidance: 3.5,
		}
		badSecretClient := &imgvid.MM7LoopbackClient{
			BaseURL:                        imgURL,
			Secret:                         "wrong-loopback-secret-0123456789",
			AllowInsecurePlainHTTPForTests: true,
		}
		_, err = badSecretClient.Generate(ctx, registry, req, imgvid.ImageGeneration, 5*time.Second)
		if !errors.As(err, &svcErr) || svcErr.Status != http.StatusForbidden || !strings.Contains(svcErr.Message, "ivc_loopback_unauthorized") {
			t.Fatalf("expected HTTP 403 ivc_loopback_unauthorized on wrong secret, got %v", err)
		}

		kokoroTaskID := hex.EncodeToString(bytes.Repeat([]byte{0xde}, 32))
		kokoroInput := []byte(`{"text":"hello","voice":"af_heart","speed_milli":1000,"seed":"1"}`)
		_, kErr := ttsWorker.Generator(kokoroRegHash).GenerateDiffusion(ctx, worker.DiffusionTask{
			TaskID:    kokoroTaskID,
			SessionID: strings.Repeat("ab", 32),
			Input:     kokoroInput,
			Generation: nodewire.GenerationContext{
				TaskType: 8,
				Params:   nodewire.GenerationParamsV1{MaxOutputTokens: 50},
			},
		})
		if !errors.As(kErr, &svcErr) || svcErr.Status != http.StatusBadRequest || !strings.Contains(svcErr.Message, "onchain_model_unsupported") {
			t.Fatalf("expected HTTP 400 onchain_model_unsupported for kokoro-82m, got %v", kErr)
		}
		if builderclient.IsRetryable(kErr) {
			t.Fatal("400 onchain_model_unsupported must be a non-retryable permanent refusal")
		}
	})
}
