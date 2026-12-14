package imgvid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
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
		BaseURL: redirector.URL,
		Secret:  "mm7-super-secret-token-012345",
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
	file := append([]byte(nil), pngSignature...)
	file = append(file, []byte("synthetic-png-payload")...)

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

	// Build a minimal registry + two-stage face v2 .ivo.json and verify PASS & REJECT via NewMM7Checker.
	regRaw := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("11", 32) + `",
  "models": {
    "flux-dev-fp8": {
      "kind": "image",
      "calls_per_step": 1,
      "specs": [{"width": 512, "height": 512, "frames": null, "steps": 4, "batch_cap": 1, "work_units": 100}]
    }
  }
}`)
	reg, err := ParseRegistry(regRaw)
	if err != nil {
		t.Fatal(err)
	}
	entry, err := reg.Entry("flux-dev-fp8")
	if err != nil {
		t.Fatal(err)
	}
	reqID := strings.Repeat("cd", 32)
	pngBytes := append(append([]byte(nil), pngSignature...), []byte("final-image")...)
	pngSum := sha256.Sum256(pngBytes)
	pngHex := hex.EncodeToString(pngSum[:])

	step0Hex := strings.Repeat("a0", 32)
	step1Hex := strings.Repeat("a1", 32)
	step2Hex := strings.Repeat("a2", 32)
	step3Hex := strings.Repeat("a3", 32)
	step0Bytes, _ := hex.DecodeString(step0Hex)
	l0, _ := mm7TypedLeafV2Hash("main_den", step0Bytes)
	lf, _ := mm7TypedLeafV2Hash("final_png", pngBytes)
	v2Root := mm7MerkleRootFromLeafDigests([][32]byte{l0, lf})

	ivoMap := map[string]any{
		"schema":          MM7SchemaIVOv1,
		"order_id":        reqID,
		"model_id":        "flux-dev-fp8",
		"seed":            uint64(42),
		"hardware_class":  map[string]any{"gpu_name": "RTX 4090"},
		"sample_rate":     0,
		"pcm_samples":     0,
		"pcm_sha256":      strings.Repeat("0", 64),
		"created_unix_ms": 1700000000000,
		"clauses":         []any{},
		"meta": map[string]any{
			"denoiser_calls":  4,
			"output_png_sha256": []string{pngHex},
			"leaf_layout":     MM7TwoStageFaceLeafLayout,
			"typed_leaf_kinds": []string{"main_den", "final_png"},
			"typed_leaf_hashes_sha256": []string{
				hex.EncodeToString(l0[:]),
				hex.EncodeToString(lf[:]),
			},
			"merkle_root": v2Root,
			"steps": []map[string]any{
				{"call_idx": 0, "batch_size": 1, "shape": []int{1, 4}, "dtype": "bfloat16", "sha256": step0Hex, "stage": "main_den"},
				{"call_idx": 1, "batch_size": 1, "shape": []int{1, 4}, "dtype": "bfloat16", "sha256": step1Hex, "stage": "main_den"},
				{"call_idx": 2, "batch_size": 1, "shape": []int{1, 4}, "dtype": "bfloat16", "sha256": step2Hex, "stage": "main_den"},
				{"call_idx": 3, "batch_size": 1, "shape": []int{1, 4}, "dtype": "bfloat16", "sha256": step3Hex, "stage": "main_den"},
			},
		},
	}
	ivoBytes, _ := json.Marshal(ivoMap)
	ivoSum := sha256.Sum256(ivoBytes)
	req := Request{Model: "flux-dev-fp8", Width: 512, Height: 512, Steps: 4, RequestID: reqID, Prompt: "hello", Seed: 42, Guidance: 3.5}
	anchorRoot, _, _, err := MM7AnchorTree(entry, req, pngBytes, ivoSum)
	if err != nil {
		t.Fatal(err)
	}

	openFile := filepath.Join(dir, "open.ivo")
	delivFile := filepath.Join(dir, "out.png")
	_ = os.WriteFile(openFile, ivoBytes, 0o600)
	_ = os.WriteFile(delivFile, pngBytes, 0o600)

	vt := VerifyTask{
		Request:        req,
		Root:           hex.EncodeToString(anchorRoot[:]),
		Opening:        openFile,
		OpeningSHA:     hex.EncodeToString(ivoSum[:]),
		Delivered:      delivFile,
		ReceiptFileSHA: pngHex,
		Steps:          []uint64{1, 3},
		Positions:      []uint64{10, 30},
		Label:          reqID,
	}

	passChecker := NewMM7Checker(reg, filepath.Join(dir, "work-pass"), nil)
	res, err := passChecker.Verify(context.Background(), "flux-dev-fp8", vt)
	if err != nil || res.Vote != "PASS" {
		t.Fatalf("expected PASS, got %+v err=%v", res, err)
	}

	rejectChecker := NewMM7Checker(reg, filepath.Join(dir, "work-rej"), func(_ context.Context, _ Entry, _ VerifyTask, _ MM7Opening, _ []byte) (map[string]bool, bool, string, error) {
		return map[string]bool{"1": true, "3": false}, false, "step 3 hash mismatch", nil
	})
	rejRes, err := rejectChecker.Verify(context.Background(), "flux-dev-fp8", vt)
	if err != nil || rejRes.Vote != "FAIL" || rejRes.Kind != "steps" {
		t.Fatalf("expected FAIL/steps, got %+v err=%v", rejRes, err)
	}
	panelVote, err := PanelVote(rejRes, [2]uint64{10, 30}, 4)
	if err != nil || panelVote.Verdict != WorkerFailed {
		t.Fatalf("PanelVote on FAIL/steps: %+v err=%v", panelVote, err)
	}
}
