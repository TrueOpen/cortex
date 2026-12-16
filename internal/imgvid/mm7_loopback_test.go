package imgvid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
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
)

func TestValidateMM7LoopbackURLAndRedirectProtection(t *testing.T) {
	for _, okURL := range []string{
		"http://127.0.0.1:8000",
		"http://127.0.0.42:18080",
		"http://[::1]:8000",
	} {
		if _, _, err := ValidateMM7LoopbackURL(okURL, ""); err != nil {
			t.Fatalf("expected %q to pass strict loopback check: %v", okURL, err)
		}
	}
	if _, _, err := ValidateMM7LoopbackURL("http://172.17.0.1:8000", "172.17.0.1/32"); err != nil {
		t.Fatalf("expected allowed CIDR to pass: %v", err)
	}
	for _, badURL := range []string{
		"http://203.0.113.10:8000",
		"http://10.0.0.8:8000",
		"http://192.168.1.20:8000",
		"http://worker.example.com:8000",
		"http://localhost:8000",
		"http://user:pass@127.0.0.1:8000",
		"http://127.0.0.1:8000?leak=1",
		"ftp://127.0.0.1:8000",
	} {
		if _, _, err := ValidateMM7LoopbackURL(badURL, ""); !errors.Is(err, ErrMM7UntrustedEndpoint) {
			t.Fatalf("expected ErrMM7UntrustedEndpoint for %q, got %v", badURL, err)
		}
	}

	// Ensure non-loopback client never dials or leaks secret.
	client := &MM7LoopbackClient{
		BaseURL: "http://203.0.113.10:8000",
		Secret:  "mm7-super-secret-token-012345",
	}
	if err := client.PinStage(context.Background(), strings.Repeat("a", 64)); !errors.Is(err, ErrMM7UntrustedEndpoint) {
		t.Fatalf("expected non-loopback PinStage to fail closed locally, got %v", err)
	}

	// Ensure HTTP 302 redirect on loopback never follows or leaks x-trueopen-ivc-token.
	var targetHits atomic.Int32
	leakTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer leakTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, leakTarget.URL+"/steal", http.StatusFound)
	}))
	defer redirector.Close()

	redirectClient := &MM7LoopbackClient{
		BaseURL:                        redirector.URL,
		Secret:                         "mm7-super-secret-token-012345",
		AllowInsecurePlainHTTPForTests: true,
	}
	if err := redirectClient.PinStage(context.Background(), strings.Repeat("b", 64)); !errors.Is(err, ErrMM7RedirectRefused) {
		t.Fatalf("expected ErrMM7RedirectRefused, got %v", err)
	}
	if targetHits.Load() != 0 {
		t.Fatalf("redirect target received %d requests; secret leak risk", targetHits.Load())
	}
}

func canonicalTestWAV(sampleRate, channels uint64, samples []int16) []byte {
	dataBytes := uint32(len(samples) * 2)
	buf := make([]byte, 0, 44+int(dataBytes))
	buf = append(buf, "RIFF"...)
	buf = binary.LittleEndian.AppendUint32(buf, 36+dataBytes)
	buf = append(buf, "WAVEfmt "...)
	buf = binary.LittleEndian.AppendUint32(buf, 16)
	buf = binary.LittleEndian.AppendUint16(buf, 1)
	buf = binary.LittleEndian.AppendUint16(buf, uint16(channels))
	buf = binary.LittleEndian.AppendUint32(buf, uint32(sampleRate))
	buf = binary.LittleEndian.AppendUint32(buf, uint32(sampleRate*channels*2))
	buf = binary.LittleEndian.AppendUint16(buf, uint16(channels*2))
	buf = binary.LittleEndian.AppendUint16(buf, 16)
	buf = append(buf, "data"...)
	buf = binary.LittleEndian.AppendUint32(buf, dataBytes)
	for _, s := range samples {
		buf = binary.LittleEndian.AppendUint16(buf, uint16(s))
	}
	return buf
}

func TestMM7AnchorTreeMatchesFileRootAcrossShapes(t *testing.T) {
	reqID := strings.Repeat("ab", 32)
	opening := []byte("{\"schema\":\"trueopen.mm7.ivo.v1\"}\n")
	commitSHA := sha256.Sum256(opening)
	png0 := append(append([]byte(nil), pngSignature...), []byte("synthetic-png-payload-0")...)
	png1 := append(append([]byte(nil), pngSignature...), []byte("synthetic-png-payload-1")...)
	multiFile, err := PackMM7MultiPNG([][]byte{png0, png1})
	if err != nil {
		t.Fatal(err)
	}

	for _, file := range [][]byte{png0, multiFile} {
		for _, steps := range []uint64{2, 3, 4, 5, 7, 16, 20, 28, 31} {
			for _, calls := range []uint64{1, 2} {
				entry := Entry{Kind: "image", CallsPerStep: calls}
				req := Request{Model: "flux-dev-fp8", RequestID: reqID, Steps: steps, Width: 512, Height: 512, Seed: 7}
				root, path, leaves, err := MM7AnchorTree(entry, req, file, commitSHA)
				if err != nil {
					t.Fatalf("steps=%d calls=%d: %v", steps, calls, err)
				}
				gotRoot, gotLeaves, err := entry.FileRoot(req, file, path)
				if err != nil || gotRoot != root || gotLeaves != leaves {
					t.Fatalf("steps=%d calls=%d FileRoot mismatch: (%x,%d,%v) != (%x,%d)",
						steps, calls, gotRoot, gotLeaves, err, root, leaves)
				}
				if err := VerifyMM7AnchorRoot(entry, req, file, opening, root); err != nil {
					t.Fatalf("VerifyMM7AnchorRoot failed: %v", err)
				}
				if err := VerifyMM7AnchorRoot(entry, req, file, []byte("tampered"), root); err == nil {
					t.Fatal("VerifyMM7AnchorRoot accepted tampered opening")
				}
			}
		}
	}

	// Speech entry across chunk counts.
	speechEntry := Entry{
		Kind: KindSpeech,
		Speech: &SpeechEntry{
			Input:        SpeechInputPhonemes,
			SampleRate:   24000,
			Channels:     1,
			ChunkSamples: 100,
			Voices:       []string{"v1"},
			Alphabet:     "abc",
		},
	}
	for _, nSamples := range []int{1, 100, 101, 250, 400, 501} {
		pcm := make([]int16, nSamples)
		for i := range pcm {
			pcm[i] = int16(i * 13)
		}
		wav := canonicalTestWAV(24000, 1, pcm)
		req := Request{Model: "fish-speech-1.5", RequestID: reqID, Seed: 99, Speech: &SpeechRequest{MaxUnits: 64, Phonemes: "abc", Voice: "v1"}}
		root, path, leaves, err := MM7AnchorTree(speechEntry, req, wav, commitSHA)
		if err != nil {
			t.Fatalf("nSamples=%d: %v", nSamples, err)
		}
		gotRoot, gotLeaves, err := speechEntry.FileRoot(req, wav, path)
		if err != nil || gotRoot != root || gotLeaves != leaves {
			t.Fatalf("speech FileRoot mismatch for nSamples=%d", nSamples)
		}
		if err := VerifyMM7AnchorRoot(speechEntry, req, wav, opening, root); err != nil {
			t.Fatalf("speech VerifyMM7AnchorRoot: %v", err)
		}
	}
}

func TestMM7LoraCatalogDuplicateSHA256Rejected(t *testing.T) {
	dir := t.TempDir()
	dupSHA := strings.Repeat("ab", 32)
	catPath := filepath.Join(dir, "dup_sha_catalog.yaml")
	catYAML := "lora_root: " + dir + "\nloras:\n" +
		"  - lora_id: style-alpha\n    filename: a.safetensors\n    sha256: " + dupSHA + "\n" +
		"  - lora_id: style-beta\n    filename: b.safetensors\n    sha256: " + dupSHA + "\n"
	if err := os.WriteFile(catPath, []byte(catYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := LoadMM7LoraCatalog(catPath)
	if err == nil || !strings.Contains(err.Error(), dupSHA) {
		t.Fatalf("expected catalog load error citing duplicate sha256 %s, got %v", dupSHA, err)
	}
}

func TestMM7LoopbackTwoPhaseStageExactBytesAndMultiPNG(t *testing.T) {
	pngA := append(append([]byte(nil), pngSignature...), []byte("image-A-bytes")...)
	pngB := append(append([]byte(nil), pngSignature...), []byte("image-B-bytes")...)

	var mu sync.Mutex
	type stagedItem struct {
		raw    []byte
		pinned bool
	}
	stages := map[string]*stagedItem{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderMM7Token) != "mm7-test-secret-0123456789" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			if r.Header.Get(HeaderMM7Pin) != "1" {
				w.WriteHeader(http.StatusBadRequest)
				_, _ = w.Write([]byte(`{"error":"missing x-trueopen-ivc-pin: 1"}`))
				return
			}
			var req mm7ImageRequestJSON
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			orderID := r.Header.Get(HeaderMM7OrderID)
			seedHeader := r.Header.Get(HeaderMM7Seed)
			openingBytes := []byte(`{"schema":"trueopen.mm7.ivo.v1","order_id":"` + orderID + `","model_id":"` + req.Model + `","seed":` + seedHeader + `,"meta":{},"padding":"` + strings.Repeat("x", 9123) + `"}` + "\n")
			if strings.Contains(req.Prompt, "MALFORMED_OPENING") {
				openingBytes = []byte(`{"schema":"wrong.schema","order_id":"` + orderID + `","model_id":"` + req.Model + `","seed":` + seedHeader + `,"meta":{}}` + "\n")
			}
			sum := sha256.Sum256(openingBytes)
			mu.Lock()
			stages[orderID] = &stagedItem{raw: openingBytes, pinned: r.Header.Get(HeaderMM7Pin) == "1"}
			mu.Unlock()
			w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			if !strings.Contains(req.Prompt, "NO_BYTES_HEADER") {
				w.Header().Set(HeaderMM7CommitmentBytes, strconv.Itoa(len(openingBytes)))
			}
			type item struct {
				B64JSON string `json:"b64_json"`
			}
			items := make([]item, req.N)
			for i := 0; i < req.N; i++ {
				src := pngA
				if i%2 == 1 {
					src = pngB
				}
				items[i] = item{B64JSON: base64.StdEncoding.EncodeToString(src)}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": items})

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/pin"):
			orderID := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, MM7StageRoutePrefix+"/"), "/pin")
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

		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, MM7StageRoutePrefix+"/"):
			orderID := strings.TrimPrefix(r.URL.Path, MM7StageRoutePrefix+"/")
			mu.Lock()
			st, ok := stages[orderID]
			var raw []byte
			if ok {
				raw = bytes.Clone(st.raw) // Non-destructive two-phase GET!
			}
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			sum := sha256.Sum256(raw)
			w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			w.Header().Set(HeaderMM7CommitmentBytes, strconv.Itoa(len(raw)))
			_, _ = w.Write(raw)

		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, MM7StageRoutePrefix+"/"):
			orderID := strings.TrimPrefix(r.URL.Path, MM7StageRoutePrefix+"/")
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

	reg, err := ParseRegistry([]byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("11", 32) + `",
  "models": {
    "sdxl-base": {
      "kind": "image",
      "calls_per_step": 1,
      "specs": [
        {"width": 512, "height": 512, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 100},
        {"width": 512, "height": 512, "frames": null, "steps": 4, "batch_cap": 1, "n": 2, "work_units": 200}
      ]
    }
  }
}`))
	if err != nil {
		t.Fatal(err)
	}
	client := &MM7LoopbackClient{
		BaseURL:                        srv.URL,
		Secret:                         "mm7-test-secret-0123456789",
		AllowInsecurePlainHTTPForTests: true,
	}

	// 1. Multi-image n=2 + exact OpeningSizeBytes from x-trueopen-ivc-commitment-bytes + two-phase GET/DELETE.
	order2 := strings.Repeat("12", 32)
	gen2, err := client.Generate(context.Background(), reg, Request{
		Model: "sdxl-base", Width: 512, Height: 512, Steps: 4, N: 2, RequestID: order2, Prompt: "two cats", Seed: 77, Guidance: 7.0,
	}, ImageGeneration, 5*time.Second)
	if err != nil {
		t.Fatalf("Generate n=2: %v", err)
	}
	wantMulti := `{"images_b64":["` + base64.StdEncoding.EncodeToString(pngA) + `","` + base64.StdEncoding.EncodeToString(pngB) + `"],"n":2,"schema":"trueopen.mm7.multi_png.v1"}` + "\n"
	if string(gen2.File) != wantMulti {
		t.Fatalf("multi_png format mismatch:\n got: %q\nwant: %q", string(gen2.File), wantMulti)
	}
	unpacked, err := UnpackMM7MultiPNG(gen2.File, 2)
	if err != nil || len(unpacked) != 2 || !bytes.Equal(unpacked[0], pngA) || !bytes.Equal(unpacked[1], pngB) {
		t.Fatalf("UnpackMM7MultiPNG failed: %v", err)
	}
	if gen2.OpeningSizeBytes == MM7DeferredOpeningSizeEstimate || gen2.OpeningSizeBytes < 9123 {
		t.Fatalf("expected exact OpeningSizeBytes > 9123, got %d", gen2.OpeningSizeBytes)
	}

	if err := client.PinStage(context.Background(), order2); err != nil {
		t.Fatalf("PinStage: %v", err)
	}
	read1, err := client.ReadStage(context.Background(), order2, gen2.OpeningHash)
	if err != nil || uint64(len(read1)) != gen2.OpeningSizeBytes {
		t.Fatalf("first ReadStage failed: len=%d want=%d err=%v", len(read1), gen2.OpeningSizeBytes, err)
	}
	read2, err := client.ConsumeStage(context.Background(), order2, gen2.OpeningHash)
	if err != nil || !bytes.Equal(read1, read2) {
		t.Fatalf("second non-destructive GET failed: err=%v", err)
	}
	destroyed, err := client.DestroyStage(context.Background(), order2)
	if err != nil || !destroyed {
		t.Fatalf("DestroyStage: destroyed=%v err=%v", destroyed, err)
	}
	if _, err := client.ReadStage(context.Background(), order2, gen2.OpeningHash); err == nil {
		t.Fatal("expected 404 after explicit DELETE")
	}

	// 2. n=1 raw PNG + R3-13 M-3 real opening size via pre-sign non-destructive GET even when
	//    x-trueopen-ivc-commitment-bytes header is omitted (never falls back to 4096 placeholder!),
	//    plus pre-sign opening structure self-check rejecting malformed openings before signing.
	order1 := strings.Repeat("34", 32)
	gen1, err := client.Generate(context.Background(), reg, Request{
		Model: "sdxl-base", Width: 512, Height: 512, Steps: 4, N: 1, RequestID: order1, Prompt: "one cat NO_BYTES_HEADER", Seed: 88, Guidance: 7.0,
	}, ImageGeneration, 5*time.Second)
	if err != nil {
		t.Fatalf("Generate n=1: %v", err)
	}
	if !bytes.Equal(gen1.File, pngA) {
		t.Fatal("n=1 delivery must remain raw PNG bytes")
	}
	if gen1.OpeningSizeBytes == MM7DeferredOpeningSizeEstimate || gen1.OpeningSizeBytes < 9123 {
		t.Fatalf("expected M-3 pre-sign GET real OpeningSizeBytes > 9123, got %d", gen1.OpeningSizeBytes)
	}

	badOrder := strings.Repeat("56", 32)
	if _, err := client.Generate(context.Background(), reg, Request{
		Model: "sdxl-base", Width: 512, Height: 512, Steps: 4, N: 1, RequestID: badOrder, Prompt: "MALFORMED_OPENING", Seed: 99, Guidance: 7.0,
	}, ImageGeneration, 5*time.Second); err == nil || !strings.Contains(err.Error(), "pre-sign opening structure check failed") {
		t.Fatalf("expected M-3 pre-sign opening structure self-check failure, got %v", err)
	}
}

func TestMM7AddendumOrderIDReadCapGuidanceSpeechReferenceRolesAndLoraCatalog(t *testing.T) {
	// 1. L-1: ValidateMM7OrderID requires exact 64 lowercase hex (rejects ".", "..", uppercase, non-64).
	for _, badID := range []string{"", ".", "..", "order-1", strings.Repeat("a", 63), strings.Repeat("a", 65), strings.Repeat("A", 64)} {
		if err := ValidateMM7OrderID(badID); err == nil {
			t.Fatalf("ValidateMM7OrderID(%q) unexpectedly succeeded", badID)
		}
	}
	validID := strings.Repeat("0f", 32)
	if err := ValidateMM7OrderID(validID); err != nil {
		t.Fatalf("ValidateMM7OrderID(%q): %v", validID, err)
	}
	if leafTypeMM7Commitment != 0x05 {
		t.Fatalf("expected leafTypeMM7Commitment=0x05 (R3-13 M-2), got 0x%02x", leafTypeMM7Commitment)
	}
	if MM7DefaultFetchTimeout != 10*time.Second {
		t.Fatalf("expected MM7DefaultFetchTimeout=10s (R3-13 M-5), got %v", MM7DefaultFetchTimeout)
	}
	if MaxMM7StageReadBytes != 64<<20 {
		t.Fatalf("expected MaxMM7StageReadBytes=64 MiB (R3-13 L-4), got %d", MaxMM7StageReadBytes)
	}

	// 2. M-8: MM7LoraCatalog nil refusal, compatible_models, and max_weight checks.
	loraSHA := strings.Repeat("ab", 32)
	var nilCat *MM7LoraCatalog
	if _, ok := nilCat.ResolveLoraID(loraSHA); ok {
		t.Fatal("nil MM7LoraCatalog must never fall back to returning raw sha256 as lora_id (M-8)")
	}
	if _, reason := nilCat.ValidateOrderLora(loraSHA, 500, "flux-dev-fp8"); reason != "lora_catalog_required" {
		t.Fatalf("expected lora_catalog_required, got %q", reason)
	}
	catDir := t.TempDir()
	catPath := filepath.Join(catDir, "lora_catalog.yaml")
	catYAML := "lora_root: " + catDir + "\nloras:\n" +
		"  - lora_id: flux-only\n    filename: flux.safetensors\n    sha256: " + loraSHA + "\n" +
		"    compatible_models: [\"flux-dev-fp8\"]\n    max_weight: 1.25\n"
	if err := os.WriteFile(catPath, []byte(catYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := LoadMM7LoraCatalog(catPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := cat.ValidateOrderLora(loraSHA, 1250, "flux-dev-fp8"); reason != "" {
		t.Fatalf("expected valid flux-dev-fp8 LoRA at max_weight, got %q", reason)
	}
	if _, reason := cat.ValidateOrderLora(loraSHA, 1251, "flux-dev-fp8"); reason != "lora_weight_exceeds_max" {
		t.Fatalf("expected lora_weight_exceeds_max, got %q", reason)
	}
	if _, reason := cat.ValidateOrderLora(loraSHA, 800, "illustrious-xl-v1"); reason != "lora_model_incompatible" {
		t.Fatalf("expected lora_model_incompatible, got %q", reason)
	}

	// 3. R3-9 (H-4, H-5, M-7): exact launch guidance_milli, reference_roles, and mm7-tts-v1 speech forms.
	regRaw := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("22", 32) + `",
  "models": {
    "m13-flux": {
      "kind": "image",
      "worker_model": "flux-dev-fp8",
      "calls_per_step": 1,
      "specs": [
        {"width": 512, "height": 512, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 100, "references": 0},
        {"width": 512, "height": 512, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 120, "references": 1}
      ],
      "order_input": {
        "form": "imgvid-ref-v1",
        "guidance_milli_min": 3500,
        "guidance_milli_max": 3500,
        "negative_prompt": "any",
        "reference_roles": ["image"],
        "reference": {"format": "png-rgb8", "width": 64, "height": 64, "max_bytes": 262144}
      }
    },
    "m15-inpaint": {
      "kind": "image",
      "worker_model": "sdxl-inpaint-controlnet",
      "calls_per_step": 1,
      "specs": [
        {"width": 512, "height": 512, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 160, "references": 2}
      ],
      "order_input": {
        "form": "imgvid-ref-v1",
        "guidance_milli_min": 7500,
        "guidance_milli_max": 7500,
        "negative_prompt": "any",
        "reference_roles": ["image", "mask"],
        "reference": {"format": "png-rgb8", "width": 64, "height": 64, "max_bytes": 262144}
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
    "m19-cosy2": {
      "kind": "speech",
      "worker_model": "cosyvoice2-0.5b",
      "samples_per_frame": 1,
      "speech": {
        "input": "mm7-tts-v1",
        "units": "weighted-v1",
        "languages": ["zh", "en"],
        "instruct_max_units": 64,
        "speed_milli_min": 750,
        "speed_milli_max": 1500,
        "sample_rate": 24000,
        "channels": 1,
        "chunk_samples": 2048,
        "voices": ["narrator"]
      },
      "specs": [{"max_units": 128, "max_frames": 240000, "work_units": 90}]
    }
  }
}`)
	reg, err := ParseRegistry(regRaw)
	if err != nil {
		t.Fatal(err)
	}
	m13Hash, _ := ModelID(reg.EnvClassID, reg.Models["m13-flux"])
	m16Hash, _ := ModelID(reg.EnvClassID, reg.Models["m16-piper"])
	m19Hash, _ := ModelID(reg.EnvClassID, reg.Models["m19-cosy2"])

	// Exact guidance check: 3500 passes, 3499 and 7000 are refused with guidance_range!
	if req, err := BuildRequest(reg, m13Hash, 100, ImageGeneration, validID, []byte(`{"prompt":"ok","negative_prompt":"","seed":"1","guidance_milli":3500,"reference_images":[]}`)); err != nil || req.Guidance != 3.5 {
		t.Fatalf("expected exact guidance 3500 -> 3.5, got req=%+v err=%v", req, err)
	}
	for _, badG := range []string{"3499", "3501", "7000"} {
		_, gErr := BuildRequest(reg, m13Hash, 100, ImageGeneration, validID, []byte(`{"prompt":"ok","negative_prompt":"","seed":"1","guidance_milli":`+badG+`,"reference_images":[]}`))
		var inErr *InputError
		if !errors.As(gErr, &inErr) || inErr.Reason != ReasonGuidanceRange {
			t.Fatalf("guidance_milli=%s must fail with ReasonGuidanceRange, got %v", badG, gErr)
		}
	}

	// M16 mm7-tts-v1: accepts explicit voice + speed_milli; refuses empty voice, phonemes, voice_prompt, unsupported language, unsupported instruct, out-of-range speed!
	m16Req, err := BuildRequest(reg, m16Hash, 40, SpeechGeneration, validID, []byte(`{"text":"你好世界","voice":"zh_CN-huayan-medium","speed_milli":1250,"seed":"7"}`))
	if err != nil || m16Req.Speech == nil || m16Req.Speech.SpeedMilli != 1250 || m16Req.Speech.Voice != "zh_CN-huayan-medium" {
		t.Fatalf("expected valid M16 mm7-tts-v1 request, got %+v err=%v", m16Req, err)
	}
	for _, tc := range []struct {
		name string
		raw  string
		want string
	}{
		{"empty_voice", `{"text":"你好","voice":"","speed_milli":1000,"seed":"7"}`, ReasonVoiceEmpty},
		{"phonemes_rejected", `{"phonemes":"abc","voice":"zh_CN-huayan-medium","speed_milli":1000,"seed":"7"}`, ReasonUnknownKey},
		{"voice_prompt_rejected", `{"text":"你好","voice":"zh_CN-huayan-medium","speed_milli":1000,"seed":"7","voice_prompt":{}}`, ReasonUnknownKey},
		{"unsupported_language", `{"text":"你好","language":"zh","voice":"zh_CN-huayan-medium","speed_milli":1000,"seed":"7"}`, ReasonUnknownKey},
		{"unsupported_instruct", `{"text":"你好","instruct":"happy","voice":"zh_CN-huayan-medium","speed_milli":1000,"seed":"7"}`, ReasonUnknownKey},
		{"speed_too_low", `{"text":"你好","voice":"zh_CN-huayan-medium","speed_milli":400,"seed":"7"}`, ReasonSpeedRange},
	} {
		_, sErr := BuildRequest(reg, m16Hash, 40, SpeechGeneration, validID, []byte(tc.raw))
		var inErr *InputError
		if !errors.As(sErr, &inErr) || inErr.Reason != tc.want {
			t.Fatalf("%s: expected InputError(%q), got %v", tc.name, tc.want, sErr)
		}
	}

	// M19 mm7-tts-v1: forwards language, instruct, speed, and voice to POST /audio/speech, and image forwards guidance_scale!
	var gotImageReq mm7ImageRequestJSON
	var gotSpeechReq mm7SpeechRequestJSON
	var gotInputB64 string
	var putInputBody []byte
	wav := canonicalTestWAV(24000, 1, make([]int16, 4096))
	png := append(append([]byte(nil), pngSignature...), []byte("img")...)

	stages := map[string][]byte{}
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderMM7Token) != "mm7-test-secret-0123456789" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == MM7ReadyzPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "models": []string{"flux-dev-fp8", "cosyvoice2-0.5b"}})
		case r.Method == http.MethodPut && strings.HasSuffix(r.URL.Path, "/input"):
			putInputBody, _ = os.ReadFile("/dev/null")
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			putInputBody = buf.Bytes()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		case r.Method == http.MethodPost && r.URL.Path == "/images/generations":
			gotInputB64 = r.Header.Get(HeaderMM7InputB64)
			_ = json.NewDecoder(r.Body).Decode(&gotImageReq)
			oid := r.Header.Get(HeaderMM7OrderID)
			op := []byte(`{"schema":"trueopen.mm7.ivo.v1","order_id":"` + oid + `","model_id":"` + gotImageReq.Model + `","seed":` + r.Header.Get(HeaderMM7Seed) + `,"meta":{}}` + "\n")
			sum := sha256.Sum256(op)
			mu.Lock()
			stages[oid] = op
			mu.Unlock()
			w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			w.Header().Set(HeaderMM7CommitmentBytes, strconv.Itoa(len(op)))
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(png)}}})
		case r.Method == http.MethodPost && r.URL.Path == "/audio/speech":
			_ = json.NewDecoder(r.Body).Decode(&gotSpeechReq)
			oid := r.Header.Get(HeaderMM7OrderID)
			op := []byte(`{"schema":"trueopen.mm7.avo.v1","order_id":"` + oid + `","model_id":"` + gotSpeechReq.Model + `","seed":` + r.Header.Get(HeaderMM7Seed) + `,"sample_rate":24000,"merkle_root":"` + strings.Repeat("aa", 32) + `"}` + "\n")
			sum := sha256.Sum256(op)
			mu.Lock()
			stages[oid] = op
			mu.Unlock()
			w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			w.Header().Set(HeaderMM7CommitmentBytes, strconv.Itoa(len(op)))
			_, _ = w.Write(wav)
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, MM7StageRoutePrefix+"/"):
			oid := strings.TrimPrefix(r.URL.Path, MM7StageRoutePrefix+"/")
			mu.Lock()
			op := stages[oid]
			mu.Unlock()
			sum := sha256.Sum256(op)
			w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			_, _ = w.Write(op)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cl := &MM7LoopbackClient{BaseURL: srv.URL, Secret: "mm7-test-secret-0123456789", AllowInsecurePlainHTTPForTests: true}
	rz, err := cl.Readyz(context.Background())
	if err != nil || !rz.OK || !rz.Models["flux-dev-fp8"] || !rz.Models["cosyvoice2-0.5b"] {
		t.Fatalf("Readyz failed: %+v err=%v", rz, err)
	}

	rawImgIn := []byte(`{"prompt":"hello","negative_prompt":"","seed":"1","guidance_milli":3500,"reference_images":[]}`)
	imgReq, err := BuildRequest(reg, m13Hash, 100, ImageGeneration, validID, rawImgIn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.GenerateWithInput(context.Background(), reg, imgReq, rawImgIn, ImageGeneration, 5*time.Second); err != nil {
		t.Fatalf("GenerateWithInput image: %v", err)
	}
	if gotImageReq.GuidanceScale != 3.5 {
		t.Fatalf("expected guidance_scale=3.5 forwarded to worker, got %v", gotImageReq.GuidanceScale)
	}
	if gotInputB64 != base64.StdEncoding.EncodeToString(rawImgIn) {
		t.Fatalf("expected x-trueopen-ivc-input-b64 header matching raw input")
	}

	// Also verify > 16 KiB input triggers PUT /internal/ivc/stage/{order_id}/input fallback!
	largeInput := bytes.Repeat([]byte("a"), MaxMM7HeaderInputBytes+512)
	if _, err := cl.GenerateWithInput(context.Background(), reg, imgReq, largeInput, ImageGeneration, 5*time.Second); err != nil {
		t.Fatalf("GenerateWithInput >16KiB: %v", err)
	}
	if !bytes.Equal(putInputBody, largeInput) {
		t.Fatalf("expected PUT /internal/ivc/stage/{order_id}/input body len=%d, got %d", len(largeInput), len(putInputBody))
	}

	m19Raw := []byte(`{"text":"Calm evening broadcast","language":"en","voice":"narrator","instruct":"Warm radio tone","speed_milli":1250,"seed":"42"}`)
	m19Req, err := BuildRequest(reg, m19Hash, 90, SpeechGeneration, strings.Repeat("1a", 32), m19Raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.GenerateWithInput(context.Background(), reg, m19Req, m19Raw, SpeechGeneration, 5*time.Second); err != nil {
		t.Fatalf("GenerateWithInput speech M19: %v", err)
	}
	if gotSpeechReq.Voice != "narrator" || gotSpeechReq.Speed != 1.25 || gotSpeechReq.Language != "en" || gotSpeechReq.Instruct == nil || *gotSpeechReq.Instruct != "Warm radio tone" {
		t.Fatalf("speech fields not forwarded cleanly: %+v", gotSpeechReq)
	}
}

func TestMM7LoraCatalogAndVerifyMM7Task(t *testing.T) {
	dir := t.TempDir()
	loraRoot := filepath.Join(dir, "loras")
	if err := os.MkdirAll(loraRoot, 0o755); err != nil {
		t.Fatal(err)
	}
	// Minimal valid .safetensors payload.
	headerJSON := []byte(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`)
	var stBuf bytes.Buffer
	_ = binary.Write(&stBuf, binary.LittleEndian, uint64(len(headerJSON)))
	stBuf.Write(headerJSON)
	stBuf.Write([]byte{0, 0, 0, 0})
	loraBytes := stBuf.Bytes()
	loraSum := sha256.Sum256(loraBytes)
	loraHex := hex.EncodeToString(loraSum[:])

	if err := os.WriteFile(filepath.Join(loraRoot, "style-v1.safetensors"), loraBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	catPath := filepath.Join(dir, "lora_catalog.yaml")
	catYAML := "lora_root: " + loraRoot + "\nloras:\n  - lora_id: style-v1\n    filename: style-v1.safetensors\n    sha256: " + loraHex + "\n"
	if err := os.WriteFile(catPath, []byte(catYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := LoadMM7LoraCatalog(catPath)
	if err != nil {
		t.Fatal(err)
	}
	if id, ok := cat.ResolveLoraID(loraHex); !ok || id != "style-v1" {
		t.Fatalf("ResolveLoraID = (%q, %v)", id, ok)
	}
	src, ok := cat.LoraSource()
	if !ok {
		t.Fatal("expected LoraSource")
	}
	stageDir := filepath.Join(dir, "staged-loras")
	if _, err := FetchLoraFile(context.Background(), stageDir, loraHex, 1<<20, []LoraSource{src}); err != nil {
		t.Fatalf("FetchLoraFile from catalog: %v", err)
	}

	// Build registry covering multi-image two-stage face + LoRA image model and F5 audio model.
	regRaw := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("11", 32) + `",
  "models": {
    "sdxl-face-lora": {
      "kind": "image",
      "calls_per_step": 1,
      "specs": [
        {"width": 512, "height": 512, "frames": null, "steps": 4, "batch_cap": 1, "n": 2, "work_units": 200, "references": 0, "loras": 1}
      ],
      "order_input": {
        "form": "imgvid-ref-v1",
        "guidance_milli_min": 1000,
        "guidance_milli_max": 20000,
        "negative_prompt": "any",
        "reference": {"format": "png-rgb8", "width": 64, "height": 64, "max_bytes": 262144},
        "lora": {
          "form": "imgvid-lora-v1",
          "max_loras": 4,
          "scale_milli_min": 0,
          "scale_milli_max": 2000,
          "apply": "peft",
          "file": {"format": "safetensors-lora-v1", "max_bytes": 10485760}
        }
      }
    },
    "f5-tts": {
      "kind": "speech",
      "samples_per_frame": 1,
      "speech": {
        "input": "phonemes",
        "alphabet": "abc",
        "sample_rate": 24000,
        "channels": 1,
        "chunk_samples": 100,
        "voices": ["v1"]
      },
      "specs": [{"max_units": 64, "max_frames": 24000, "work_units": 80}]
    }
  }
}`)
	reg, err := ParseRegistry(regRaw)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := reg.Entry("sdxl-face-lora")
	if err != nil {
		t.Fatal(err)
	}

	reqID := strings.Repeat("cd", 32)
	png0 := append(append([]byte(nil), pngSignature...), []byte("final-image-0")...)
	png1 := append(append([]byte(nil), pngSignature...), []byte("final-image-1")...)
	png0Sum, png1Sum := sha256.Sum256(png0), sha256.Sum256(png1)
	png0Hex, png1Hex := hex.EncodeToString(png0Sum[:]), hex.EncodeToString(png1Sum[:])
	deliveredMulti, err := PackMM7MultiPNG([][]byte{png0, png1})
	if err != nil {
		t.Fatal(err)
	}
	deliveredMultiSum := sha256.Sum256(deliveredMulti)
	deliveredMultiHex := hex.EncodeToString(deliveredMultiSum[:])

	buildPerImage := func(imgIdx int, finalPNG []byte, outHex string) (map[string]any, [32]byte) {
		baseBytes := append(append([]byte(nil), pngSignature...), []byte("base-"+strconv.Itoa(imgIdx))...)
		cropBytes := append(append([]byte(nil), pngSignature...), []byte("crop-"+strconv.Itoa(imgIdx))...)
		mainSteps := make([]map[string]any, 4)
		kinds := make([]string, 0, 10)
		hashes := make([]string, 0, 10)
		var digests [][32]byte
		for s := 0; s < 4; s++ {
			stepPayload := []byte{byte(imgIdx), byte(s), 0xaa, 0xbb}
			stepSum := sha256.Sum256(stepPayload)
			lh, _ := mm7TypedLeafV2Hash("main_den", stepPayload)
			kinds = append(kinds, "main_den")
			hashes = append(hashes, hex.EncodeToString(lh[:]))
			digests = append(digests, lh)
			mainSteps[s] = map[string]any{
				"step_idx": s,
				"shape":    []int{1, 4},
				"dtype":    "float16",
				"sha256":   hex.EncodeToString(stepSum[:]),
			}
		}
		baseLH, _ := mm7TypedLeafV2Hash("base_png", baseBytes)
		kinds = append(kinds, "base_png")
		hashes = append(hashes, hex.EncodeToString(baseLH[:]))
		digests = append(digests, baseLH)

		cropLH, _ := mm7TypedLeafV2Hash("face_crop_png", cropBytes)
		kinds = append(kinds, "face_crop_png")
		hashes = append(hashes, hex.EncodeToString(cropLH[:]))
		digests = append(digests, cropLH)

		faceSteps := make([]map[string]any, 4)
		for fs := 0; fs < 4; fs++ {
			fp := []byte{byte(imgIdx), byte(fs), 0xcc, 0xdd}
			fSum := sha256.Sum256(fp)
			flh, _ := mm7TypedLeafV2Hash("face_den", fp)
			kinds = append(kinds, "face_den")
			hashes = append(hashes, hex.EncodeToString(flh[:]))
			digests = append(digests, flh)
			faceSteps[fs] = map[string]any{
				"step_idx": fs,
				"shape":    []int{1, 4},
				"dtype":    "float16",
				"sha256":   hex.EncodeToString(fSum[:]),
			}
		}
		finalLH, _ := mm7TypedLeafV2Hash("final_png", finalPNG)
		kinds = append(kinds, "final_png")
		hashes = append(hashes, hex.EncodeToString(finalLH[:]))
		digests = append(digests, finalLH)

		subRootHex := mm7MerkleRootFromLeafDigests(digests)
		subRoot32, _ := hash32(subRootHex)
		baseSum := sha256.Sum256(baseBytes)
		cropSum := sha256.Sum256(cropBytes)
		return map[string]any{
			"image_idx":          imgIdx,
			"leaf_layout":        MM7TwoStageFaceLeafLayout,
			"main_steps":         mainSteps,
			"base_png_sha256":    hex.EncodeToString(baseSum[:]),
			"faces":              []map[string]any{{"face_idx": 0, "face_order_idx": 0, "crop_png_sha256": hex.EncodeToString(cropSum[:]), "steps": faceSteps}},
			"output_png_sha256":  outHex,
			"typed_leaf_kinds":   kinds,
			"typed_leaf_hashes_sha256": hashes,
			"subtree_merkle_root": subRootHex,
		}, subRoot32
	}

	img0Map, sub0 := buildPerImage(0, png0, png0Hex)
	img1Map, sub1 := buildPerImage(1, png1, png1Hex)
	topMerkle := mm7MerkleRootFromLeafDigests([][32]byte{sub0, sub1})

	makeIVO := func(committedLoras []map[string]any) ([]byte, [32]byte, [32]byte) {
		ivoMap := map[string]any{
			"schema":          MM7SchemaIVOv1,
			"hook_version":    "mm7-ivo-v2",
			"order_id":        reqID,
			"model_id":        "sdxl-face-lora",
			"seed":            uint64(42),
			"hardware_class":  map[string]any{"gpu_name": "OTHER_HOST_GPU_NEVER_HARD_REJECT"},
			"loras":           committedLoras,
			"created_unix_ms": 1700000000000,
			"meta": map[string]any{
				"request_params": map[string]any{
					"mode":                 "txt2img",
					"n":                    2,
					"width":                512,
					"height":               512,
					"req_steps":            4,
					"effective_steps":      4,
					"face_detailer":        true,
					"face_effective_steps": 4,
				},
				"images":            []map[string]any{img0Map, img1Map},
				"output_png_sha256": []string{png0Hex, png1Hex},
				"merkle_root":       topMerkle,
			},
		}
		raw, _ := json.Marshal(ivoMap)
		sum := sha256.Sum256(raw)
		req := Request{
			Model: "sdxl-face-lora", Width: 512, Height: 512, Steps: 4, N: 2,
			RequestID: reqID, Prompt: "hello", Seed: 42, Guidance: 3.5,
			ReferenceImages: []string{},
			Loras:           []LoraRef{{SHA256: loraHex, ScaleMilli: 850}},
		}
		root, _, _, rErr := MM7AnchorTree(entry, req, deliveredMulti, sum)
		if rErr != nil {
			t.Fatal(rErr)
		}
		return raw, sum, root
	}

	req := Request{
		Model: "sdxl-face-lora", Width: 512, Height: 512, Steps: 4, N: 2,
		RequestID: reqID, Prompt: "hello", Seed: 42, Guidance: 3.5,
		ReferenceImages: []string{},
		Loras:           []LoraRef{{SHA256: loraHex, ScaleMilli: 850}},
	}

	// 1. Honest n=2 + matching LoRA (ignoring extra lora_id field) + differing hardware_class -> PASS!
	ivoBytes, ivoSum, anchorRoot := makeIVO([]map[string]any{{"lora_id": "ignored-id", "sha256": loraHex, "scale_milli": 850}})
	openFile := filepath.Join(dir, "open.ivo")
	delivFile := filepath.Join(dir, "out.multi.json")
	_ = os.WriteFile(openFile, ivoBytes, 0o600)
	_ = os.WriteFile(delivFile, deliveredMulti, 0o600)

	vt := VerifyTask{
		Request:        req,
		Root:           hex.EncodeToString(anchorRoot[:]),
		Opening:        openFile,
		OpeningSHA:     hex.EncodeToString(ivoSum[:]),
		Delivered:      delivFile,
		ReceiptFileSHA: deliveredMultiHex,
		Steps:          []uint64{1, 3},
		Positions:      []uint64{10, 30},
		Label:          reqID,
		LoraDir:        stageDir,
	}

	passChecker := NewMM7Checker(reg, filepath.Join(dir, "work-pass"), nil)
	res, err := passChecker.Verify(context.Background(), "sdxl-face-lora", vt)
	if err != nil || res.Vote != "PASS" {
		t.Fatalf("expected PASS, got %+v err=%v", res, err)
	}

	// 2. R3-4 F1: worker commits [] for a LoRA order -> FAIL kind="opening" (HARD_REJECT)!
	emptyLoraIVO, emptyLoraSum, emptyLoraRoot := makeIVO([]map[string]any{})
	emptyLoraFile := filepath.Join(dir, "open-empty-lora.ivo")
	_ = os.WriteFile(emptyLoraFile, emptyLoraIVO, 0o600)
	badLoraVT := vt
	badLoraVT.Opening = emptyLoraFile
	badLoraVT.OpeningSHA = hex.EncodeToString(emptyLoraSum[:])
	badLoraVT.Root = hex.EncodeToString(emptyLoraRoot[:])
	badLoraRes, err := passChecker.Verify(context.Background(), "sdxl-face-lora", badLoraVT)
	if err != nil || badLoraRes.Vote != "FAIL" || badLoraRes.Kind != "opening" {
		t.Fatalf("expected FAIL/opening when worker commits [] for LoRA order, got %+v err=%v", badLoraRes, err)
	}

	// 3. Sampled denoiser step replay mismatch -> FAIL kind="steps" -> PanelVote WorkerFailed.
	rejectChecker := NewMM7Checker(reg, filepath.Join(dir, "work-rej"), func(_ context.Context, _ Entry, _ VerifyTask, _ MM7Opening, _ []byte) (map[string]bool, bool, string, error) {
		return map[string]bool{"1": true, "3": false}, false, "step 3 hash mismatch", nil
	})
	rejRes, err := rejectChecker.Verify(context.Background(), "sdxl-face-lora", vt)
	if err != nil || rejRes.Vote != "FAIL" || rejRes.Kind != "steps" {
		t.Fatalf("expected FAIL/steps, got %+v err=%v", rejRes, err)
	}
	panelVote, err := PanelVote(rejRes, [2]uint64{10, 30}, 4)
	if err != nil || panelVote.Verdict != WorkerFailed {
		t.Fatalf("PanelVote on FAIL/steps: %+v err=%v", panelVote, err)
	}

	// 4. Audio M18 (mm7-audio-f5-v2): missing philox_c0 -> FAIL kind="opening", present philox_c0 -> PASS.
	f5Entry, err := reg.Entry("f5-tts")
	if err != nil {
		t.Fatal(err)
	}
	wav := canonicalTestWAV(24000, 1, make([]int16, 200))
	wavSum := sha256.Sum256(wav)
	pcmSum := sha256.Sum256(wav[wavHeaderSize:])
	velLeaf, _ := mm7TypedLeafV2Hash("f5_vel_step", []byte("vel-step-0"))
	finalWAVLeaf, _ := mm7TypedLeafV2Hash("final_wav", wav)
	avoRootHex := mm7MerkleRootFromLeafDigests([][32]byte{velLeaf, finalWAVLeaf})
	speechReq := Request{Model: "f5-tts", RequestID: reqID, Seed: 7, Speech: &SpeechRequest{MaxUnits: 64, Phonemes: "abc", Voice: "v1"}}
	wavPath := filepath.Join(dir, "out.wav")
	_ = os.WriteFile(wavPath, wav, 0o600)

	checkF5Clause := func(clause map[string]any) VerifyResult {
		avoRaw, _ := json.Marshal(map[string]any{
			"schema":                   MM7SchemaAVOv1,
			"hook_version":             "mm7-avo-v2",
			"order_id":                 reqID,
			"model_id":                 "f5-tts",
			"seed":                     uint64(7),
			"sample_rate":              24000,
			"pcm_samples":              200,
			"pcm_sha256":               hex.EncodeToString(pcmSum[:]),
			"committed_units":          10,
			"leaf_layout":              MM7AudioF5LeafLayout,
			"typed_leaf_kinds":         []string{"f5_vel_step", "final_wav"},
			"typed_leaf_hashes_sha256": []string{hex.EncodeToString(velLeaf[:]), hex.EncodeToString(finalWAVLeaf[:])},
			"merkle_root":              avoRootHex,
			"clauses":                  []map[string]any{clause},
		})
		avoSum := sha256.Sum256(avoRaw)
		aRoot, _, _, aErr := MM7AnchorTree(f5Entry, speechReq, wav, avoSum)
		if aErr != nil {
			t.Fatal(aErr)
		}
		avoPath := filepath.Join(dir, "f5.avo")
		_ = os.WriteFile(avoPath, avoRaw, 0o600)
		r, vErr := passChecker.Verify(context.Background(), "f5-tts", VerifyTask{
			Request:        speechReq,
			Root:           hex.EncodeToString(aRoot[:]),
			Opening:        avoPath,
			OpeningSHA:     hex.EncodeToString(avoSum[:]),
			Delivered:      wavPath,
			ReceiptFileSHA: hex.EncodeToString(wavSum[:]),
			Positions:      []uint64{11, 22},
			Label:          reqID,
		})
		if vErr != nil {
			t.Fatal(vErr)
		}
		return r
	}
	if badF5 := checkF5Clause(map[string]any{"subchunk_idx": 0}); badF5.Vote != "FAIL" || badF5.Kind != "opening" {
		t.Fatalf("expected FAIL/opening when M18 philox_c0 is missing, got %+v", badF5)
	}
	if okF5 := checkF5Clause(map[string]any{"subchunk_idx": 0, "philox_c0": 0}); okF5.Vote != "PASS" {
		t.Fatalf("expected PASS when M18 philox_c0=0 is present, got %+v", okF5)
	}
}

func TestMM7SpeechV1HubRegistryFormCompatibility(t *testing.T) {
	envRaw := json.RawMessage(`{"cpu_arch":"x86_64"}`)
	envID, err := EnvClassID(envRaw)
	if err != nil {
		t.Fatal(err)
	}
	regJSON := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + envID + `",
  "env_class": ` + string(envRaw) + `,
  "models": {
    "piper-en-lessac": {
      "kind": "speech",
      "worker_model": "piper-en-lessac",
      "samples_per_frame": 256,
      "speech": {
        "input": "mm7-speech-v1",
        "sample_rate": 22050,
        "channels": 1,
        "chunk_samples": 256,
        "voices": ["en_US-lessac-medium"],
        "speed_milli_min": 500,
        "speed_milli_max": 2000
      },
      "order_input": {
        "form": "mm7-speech-v1",
        "voices": ["en_US-lessac-medium"],
        "speed_milli_min": 500,
        "speed_milli_max": 2000,
        "allow_phonemes": false,
        "allow_instruct": false
      },
      "specs": [{"max_units": 128, "max_frames": 4000, "work_units": 40}]
    }
  }
}`)
	reg, err := ParseRegistry(regJSON)
	if err != nil {
		t.Fatalf("ParseRegistry: %v", err)
	}
	regHash, err := ModelID(reg.EnvClassID, reg.Models["piper-en-lessac"])
	if err != nil {
		t.Fatal(err)
	}
	taskID := strings.Repeat("c1", 32)
	req, err := BuildRequest(reg, regHash, 40, SpeechGeneration, taskID, []byte(`{"text":"hello","voice":"en_US-lessac-medium","speed_milli":750,"seed":"42"}`))
	if err != nil {
		t.Fatalf("BuildRequest mm7-speech-v1 valid: %v", err)
	}
	if req.Speech == nil || req.Speech.Form != SpeechInputMM7Speech || req.Speech.SpeedMilli != 750 || req.Speech.Voice != "en_US-lessac-medium" {
		t.Fatalf("unexpected assembled speech request: %+v", req.Speech)
	}
	if _, err := BuildRequest(reg, regHash, 40, SpeechGeneration, taskID, []byte(`{"text":"hello","voice":"en_US-lessac-medium","speed_milli":499,"seed":"42"}`)); err == nil {
		t.Fatal("expected speed_milli=499 < speed_min=0.5 to be rejected")
	}
	if _, err := BuildRequest(reg, regHash, 40, SpeechGeneration, taskID, []byte(`{"phonemes":"h@lo","voice":"en_US-lessac-medium","speed_milli":1000,"seed":"42"}`)); err == nil {
		t.Fatal("expected phonemes to be rejected on mm7-speech-v1")
	}
}
