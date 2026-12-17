package modelprofilebuilder_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func TestBuildDiffusionProfileRequiresExplicitSchemaHash(t *testing.T) {
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not found in PATH")
	}

	scriptPath, err := filepath.Abs("build_diffusion_profile.py")
	if err != nil {
		t.Fatalf("abs script path: %v", err)
	}
	vectorPath, err := filepath.Abs(filepath.Join("testdata", "model_profile_diffusion_v1.json"))
	if err != nil {
		t.Fatalf("abs vector path: %v", err)
	}

	// 1. Existing wire framing, speech, and comfy selftests must all pass.
	for _, flagArgs := range [][]string{
		{"--selftest", vectorPath},
		{"--selftest-speech"},
		{"--selftest-comfy"},
	} {
		cmd := exec.Command(py, append([]string{scriptPath}, flagArgs...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("selftest %v failed: %v\n%s", flagArgs, err, string(out))
		}
	}

	tmp := t.TempDir()

	// Build a minimal ComfyUI Video registry + a minimal diffusers SDXL Image P1 registry + snapshot.
	envBytes := []byte(`{"gpu":{"name":"test"}}`)
	envID := sha256Hex(envBytes)

	videoEntry := map[string]any{
		"calls_per_step": 1,
		"file_check":     map[string]any{"bytes_reproducible": false, "min_psnr_db": 25},
		"kind":           "video",
		"pipeline":       "wan22-i2v-a14b-comfyui-v1",
		"source":         map[string]any{"repo": "Comfy-Org/Wan_2.2_ComfyUI_Repackaged", "revision": strings.Repeat("1", 40)},
		"specs": []any{
			map[string]any{"batch_cap": 1, "fps": 16, "frames": 81, "height": 480, "loras": 0, "references": 1, "steps": 4, "width": 832, "work_units": 2493},
		},
		"weights": map[string]any{
			"vae": map[string]any{"bytes": 3, "file": "vae/vae.safetensors", "sha256": sha256Hex([]byte("vae"))},
		},
	}
	videoCanon, err := json.Marshal(videoEntry)
	if err != nil {
		t.Fatalf("marshal videoEntry: %v", err)
	}
	videoPreimage := []byte(`["` + envID + `",` + string(videoCanon) + `]`)
	videoModelID := sha256Hex(videoPreimage)

	snapDir := filepath.Join(tmp, "p1-snap")
	if err := os.MkdirAll(filepath.Join(snapDir, "tokenizer"), 0o755); err != nil {
		t.Fatalf("mkdir snap: %v", err)
	}
	modelIndexBytes := []byte(`{"_class_name":"StableDiffusionXLPipeline"}`)
	vocabBytes := []byte(`{"a":0}`)
	weightBytes := []byte("illustrious-weights")
	if err := os.WriteFile(filepath.Join(snapDir, "model_index.json"), modelIndexBytes, 0o644); err != nil {
		t.Fatalf("write model_index.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "tokenizer", "vocab.json"), vocabBytes, 0o644); err != nil {
		t.Fatalf("write vocab.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(snapDir, "Illustrious-XL-v2.0.safetensors"), weightBytes, 0o644); err != nil {
		t.Fatalf("write weights: %v", err)
	}

	imageEntry := map[string]any{
		"calls_per_step": 2,
		"dtype":          "fp32",
		"files": map[string]any{
			"Illustrious-XL-v2.0.safetensors": []any{len(weightBytes), sha256Hex(weightBytes)},
			"model_index.json":                []any{len(modelIndexBytes), sha256Hex(modelIndexBytes)},
			"tokenizer/vocab.json":            []any{len(vocabBytes), sha256Hex(vocabBytes)},
		},
		"kind":     "image",
		"pipeline": "sdxl-illustrious-p1",
		"repo":     "OnomaAIResearch/Illustrious-XL-v2.0",
		"revision": "69459c1fe6f46db41ab31e6114f05acc0e06bcaa",
		"specs": []any{
			map[string]any{"height": 1024, "loras": 0, "n": 1, "references": 0, "steps": 24, "width": 1024, "work_units": 750},
		},
	}
	imageCanon, err := json.Marshal(imageEntry)
	if err != nil {
		t.Fatalf("marshal imageEntry: %v", err)
	}
	imagePreimage := []byte(`["` + envID + `",` + string(imageCanon) + `]`)
	imageModelID := sha256Hex(imagePreimage)

	regDoc := map[string]any{
		"env_class":    map[string]any{"gpu": map[string]any{"name": "test"}},
		"env_class_id": envID,
		"format":       "ivc-registry-1",
		"model_ids": map[string]any{
			"illustrious-xl": imageModelID,
			"wan22-i2v-a14b": videoModelID,
		},
		"models": map[string]any{
			"illustrious-xl": imageEntry,
			"wan22-i2v-a14b": videoEntry,
		},
	}
	regRaw, err := json.Marshal(regDoc)
	if err != nil {
		t.Fatalf("marshal regDoc: %v", err)
	}
	regPath := filepath.Join(tmp, "registry.json")
	if err := os.WriteFile(regPath, regRaw, 0o644); err != nil {
		t.Fatalf("write registry.json: %v", err)
	}

	proposer := "trueopen1pvxuklc5mm6pyf2rhddh6mwwm6073pmxvr4jps"

	// 2. H-2 / R7-M5: Omitting --schema-hash MUST exit non-zero (for both video and image entries).
	for _, entryName := range []string{"wan22-i2v-a14b", "illustrious-xl"} {
		args := []string{
			scriptPath,
			"--registry", regPath,
			"--entry", entryName,
			"--chain-id", "trueopen-testnet-1",
			"--proposer-address", proposer,
			"--max-opening-bytes", "50331648",
			"--output-dir", filepath.Join(tmp, "out-missing-"+entryName),
		}
		if entryName == "illustrious-xl" {
			args = append(args, "--snapshot", snapDir)
		}
		out, err := exec.Command(py, args...).CombinedOutput()
		if err == nil {
			t.Fatalf("expected non-zero exit when --schema-hash is omitted for %s, got success:\n%s", entryName, string(out))
		}
		if !strings.Contains(string(out), "--schema-hash is required") {
			t.Fatalf("expected '--schema-hash is required' in stderr for %s, got:\n%s", entryName, string(out))
		}
	}

	// 3. Video rebuilding with explicit --schema-hash 0x9999... succeeds and preserves 0x9999...
	legacyVideoSchema := "0x" + strings.Repeat("9", 64)
	outVideo := filepath.Join(tmp, "out-video")
	cmdVideo := exec.Command(
		py, scriptPath,
		"--registry", regPath,
		"--entry", "wan22-i2v-a14b",
		"--chain-id", "trueopen-testnet-1",
		"--proposer-address", proposer,
		"--max-opening-bytes", "52428800",
		"--schema-hash", legacyVideoSchema,
		"--output-dir", outVideo,
	)
	if out, err := cmdVideo.CombinedOutput(); err != nil {
		t.Fatalf("video build with explicit 0x9999... failed: %v\n%s", err, string(out))
	}
	videoRegBytes, err := os.ReadFile(filepath.Join(outVideo, "registration.json"))
	if err != nil {
		t.Fatalf("read video registration.json: %v", err)
	}
	var videoReg map[string]any
	if err := json.Unmarshal(videoRegBytes, &videoReg); err != nil {
		t.Fatalf("unmarshal video registration.json: %v", err)
	}
	videoProj := videoReg["chain_projection"].(map[string]any)
	if got := videoProj["schema_hash"]; got != legacyVideoSchema {
		t.Fatalf("video schema_hash = %v, want %s", got, legacyVideoSchema)
	}

	// 4. P1 Image building with explicit --schema-hash 0x030219a8... succeeds and embeds 0x030219a8...
	p1Schema := "0x030219a8b91b26197f17fda5f49a89aeb2a5822da15e08131b2d208f3f2b1b53"
	outP1 := filepath.Join(tmp, "out-p1")
	cmdP1 := exec.Command(
		py, scriptPath,
		"--registry", regPath,
		"--entry", "illustrious-xl",
		"--snapshot", snapDir,
		"--verify-files",
		"--chain-id", "trueopen-testnet-1",
		"--proposer-address", proposer,
		"--max-opening-bytes", "50331648",
		"--schema-hash", p1Schema,
		"--output-dir", outP1,
	)
	if out, err := cmdP1.CombinedOutput(); err != nil {
		t.Fatalf("P1 build with explicit 0x030219a8... failed: %v\n%s", err, string(out))
	}
	p1RegBytes, err := os.ReadFile(filepath.Join(outP1, "registration.json"))
	if err != nil {
		t.Fatalf("read P1 registration.json: %v", err)
	}
	var p1Reg map[string]any
	if err := json.Unmarshal(p1RegBytes, &p1Reg); err != nil {
		t.Fatalf("unmarshal P1 registration.json: %v", err)
	}
	p1Proj := p1Reg["chain_projection"].(map[string]any)
	if got := p1Proj["schema_hash"]; got != p1Schema {
		t.Fatalf("P1 schema_hash = %v, want %s", got, p1Schema)
	}
}
