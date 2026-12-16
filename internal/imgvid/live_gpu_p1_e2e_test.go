package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLiveGPUCortexP1E2E executes a real Go-to-Python live-GPU end-to-end test on
// RTX_PRO_6000_S when P1_LIVE_GPU_E2E=1 is set:
//  1. MM7LoopbackClient.Readyz (verifies recompute_backend == "production_gpu", guidance == 7000, LoRA whitelist);
//  2. MM7LoopbackClient.GenerateWithInput across 0-LoRA (n=1) and 2-LoRA (n=2, 63-bit seed) orders;
//  3. MM7LoopbackClient.ReadStageBundle (streaming tar recovery: input.bin, output.bin, anchor-opening.ivo);
//  4. MM7AnchorTree (0x06 raw order_input leaf + 0x05 opening leaf + 0x04 file leaf) + Entry.FileRoot audit path check;
//  5. EffectiveDenoiseSteps + SampleFromRaw -> Checker.Verify (python -m ivc_audio.mm7_v1_cli verify over UDS);
//  6. Tampered opening negative test -> Checker.Verify votes FAIL (never VERIFIER_FAIL);
//  7. MM7LoopbackClient.DestroyStage cleanup.
func TestLiveGPUCortexP1E2E(t *testing.T) {
	if os.Getenv("P1_LIVE_GPU_E2E") != "1" {
		t.Skip("set P1_LIVE_GPU_E2E=1 on the RTX_PRO_6000_S calibration host to run live GPU Go-to-Python E2E")
	}

	ctx := context.Background()
	workerURL := os.Getenv("P1_WORKER_URL")
	if workerURL == "" {
		workerURL = "http://127.0.0.1:8002"
	}
	secret := strings.TrimSpace(os.Getenv("P1_LOOPBACK_SECRET"))
	regDir := strings.TrimSpace(os.Getenv("P1_REG_DIR"))
	loraCatalogPath := strings.TrimSpace(os.Getenv("P1_LORA_CATALOG"))
	loraBySHADir := strings.TrimSpace(os.Getenv("P1_LORA_BY_SHA_DIR"))
	pyBin := strings.TrimSpace(os.Getenv("P1_PYTHON_BIN"))
	if pyBin == "" {
		pyBin = "/opt/venv/bin/python"
	}

	rawReg, err := os.ReadFile(filepath.Join(regDir, "registry.json"))
	if err != nil {
		t.Fatalf("read registry.json: %v", err)
	}
	registry, err := ParseRegistry(rawReg)
	if err != nil {
		t.Fatalf("ParseRegistry: %v", err)
	}
	entry, err := registry.Entry("illustrious-xl")
	if err != nil {
		t.Fatalf("registry.Entry: %v", err)
	}
	cat, err := LoadMM7LoraCatalog(loraCatalogPath)
	if err != nil {
		t.Fatalf("LoadMM7LoraCatalog: %v", err)
	}

	var mtlsCfg *MM7MTLSConfig
	if caFile := strings.TrimSpace(os.Getenv("CORTEX_LIVE_P1_MTLS_CA_FILE")); caFile != "" {
		mtlsCfg = &MM7MTLSConfig{
			CAFile:         caFile,
			PubkeyHash:     strings.TrimSpace(os.Getenv("CORTEX_LIVE_P1_MTLS_PUBKEY_HASH")),
			ClientCertFile: strings.TrimSpace(os.Getenv("CORTEX_LIVE_P1_MTLS_CLIENT_CERT_FILE")),
			ClientKeyFile:  strings.TrimSpace(os.Getenv("CORTEX_LIVE_P1_MTLS_CLIENT_KEY_FILE")),
			ServerName:     strings.TrimSpace(os.Getenv("CORTEX_LIVE_P1_MTLS_SERVER_NAME")),
		}
	}
	client := &MM7LoopbackClient{
		BaseURL:                        workerURL,
		Secret:                         secret,
		MTLS:                           mtlsCfg,
		LoraCatalog:                    cat,
		FetchTimeout:                   120 * time.Second,
		AllowInsecurePlainHTTPForTests: mtlsCfg == nil && strings.HasPrefix(workerURL, "http://"),
	}

	ready, err := client.Readyz(ctx)
	if err != nil {
		t.Fatalf("Readyz: %v", err)
	}
	det := ready.URLDetails[strings.TrimRight(workerURL, "/")]
	if !ready.OK || det.RecomputeBackend != "production_gpu" || det.GuidanceMilliByModel["illustrious-xl"] != 7000 {
		t.Fatalf("unexpected Readyz details: %+v", det)
	}

	shas := cat.SHA256sForModel("illustrious-xl")
	if len(shas) < 2 {
		t.Fatalf("expected >= 2 whitelisted LoRAs, got %v", shas)
	}

	workDir := t.TempDir()
	checker := NewChecker(pyBin, []string{"-m", "ivc_audio.mm7_v1_cli"}, regDir, workDir)

	type tcSpec struct {
		name      string
		reqID     string
		n         uint64
		steps     uint64
		seed      uint64
		workUnits uint64
		loras     []LoraRef
	}
	cases := []tcSpec{
		{
			name:      "txt2img_0lora_n1",
			reqID:     strings.Repeat("a7", 32),
			n:         1,
			steps:     16,
			seed:      (uint64(1) << 57) + 4242,
			workUnits: 750,
			loras:     []LoraRef{},
		},
		{
			name:      "txt2img_2lora_n2_63bitseed",
			reqID:     strings.Repeat("b8", 32),
			n:         2,
			steps:     24,
			seed:      (uint64(1) << 61) + 9001,
			workUnits: 1500,
			loras: []LoraRef{
				{SHA256: shas[0], ScaleMilli: 850},
				{SHA256: shas[1], ScaleMilli: 750},
			},
		},
	}

	type caseSummary struct {
		Name             string   `json:"name"`
		RequestID        string   `json:"request_id"`
		AnchorRoot       string   `json:"anchor_root"`
		OpeningBytes     uint64   `json:"opening_bytes"`
		FileBytes        int      `json:"file_bytes"`
		SampledSteps     []uint64 `json:"sampled_steps"`
		HonestVote       string   `json:"honest_vote"`
		TamperedVote     string   `json:"tampered_vote"`
		TamperedReason   string   `json:"tampered_reason"`
		StageDestroyedOK bool     `json:"stage_destroyed_ok"`
	}
	var report []caseSummary

	for _, tc := range cases {
		inMap := map[string]any{
			"prompt":           "1girl, solo, silver hair, starry night sky, masterpiece, best quality",
			"negative_prompt":  nil,
			"seed":             json.Number(strings.TrimSpace(formatUint(tc.seed))),
			"guidance_milli":   7000,
			"reference_images": []string{},
			"loras":            tc.loras,
		}
		// Marshal seed as decimal string per IVC order input §4.2!
		inMap["seed"] = formatUint(tc.seed)
		rawInput, _ := json.Marshal(inMap)
		inHash := sha256.Sum256(rawInput)

		req := Request{
			Model:             "illustrious-xl",
			Width:             1024,
			Height:            1024,
			Frames:            nil,
			Steps:             tc.steps,
			N:                 tc.n,
			RequestID:         tc.reqID,
			Prompt:            "1girl, solo, silver hair, starry night sky, masterpiece, best quality",
			NegativePromptNil: true,
			Seed:              tc.seed,
			Guidance:          7.0,
			ReferenceImages:   []string{},
			Loras:             tc.loras,
		}

		gen, err := client.GenerateWithInput(ctx, registry, req, rawInput, ImageGeneration, 180*time.Second)
		if err != nil {
			t.Fatalf("%s GenerateWithInput: %v", tc.name, err)
		}

		// Verify streaming tar recovery via ReadStageBundle!
		recIn, recOut, recOpen, err := client.ReadStageBundle(ctx, tc.reqID, entry, inHash, gen.OutputHash, gen.OpeningHash)
		if err != nil {
			t.Fatalf("%s ReadStageBundle: %v", tc.name, err)
		}
		if sha256.Sum256(recIn) != inHash || sha256.Sum256(recOut) != gen.OutputHash || sha256.Sum256(recOpen) != gen.OpeningHash {
			t.Fatalf("%s ReadStageBundle hash mismatch", tc.name)
		}

		// Verify 0x06 + 0x05 + 0x04 MM7AnchorTree & Entry.FileRoot audit path!
		root, filePath, leafCount, err := MM7AnchorTree(entry, req, recOut, gen.OpeningHash, inHash)
		if err != nil {
			t.Fatalf("%s MM7AnchorTree: %v", tc.name, err)
		}
		if root != gen.AnchorRoot {
			t.Fatalf("%s AnchorRoot mismatch: %x != %x", tc.name, root, gen.AnchorRoot)
		}
		rebuiltRoot, rebuiltLeaves, err := entry.FileRoot(req, recOut, filePath)
		if err != nil || rebuiltRoot != root || rebuiltLeaves != leafCount {
			t.Fatalf("%s FileRoot mismatch: err=%v root=%x/%x leaves=%d/%d", tc.name, err, rebuiltRoot, root, rebuiltLeaves, leafCount)
		}

		// EffectiveDenoiseSteps + SampleFromRaw!
		_, effSteps, err := EffectiveDenoiseSteps(entry, req)
		if err != nil {
			t.Fatalf("%s EffectiveDenoiseSteps: %v", tc.name, err)
		}
		rawPos := [2]uint64{0x123456789abcdef0, 0xfedcba9876543210}
		sampled, err := SampleFromRaw(rawPos, effSteps)
		if err != nil {
			t.Fatalf("%s SampleFromRaw: %v", tc.name, err)
		}

		inPath := filepath.Join(workDir, tc.reqID+".input.bin")
		openPath := filepath.Join(workDir, tc.reqID+".ivo")
		delivPath := filepath.Join(workDir, tc.reqID+".bin")
		_ = os.WriteFile(inPath, recIn, 0o600)
		_ = os.WriteFile(openPath, recOpen, 0o600)
		_ = os.WriteFile(delivPath, recOut, 0o600)

		vCtx, cancel := context.WithTimeout(ctx, 180*time.Second)
		vTask := VerifyTask{
			Request:        req,
			Root:           hex.EncodeToString(root[:]),
			InputFile:      inPath,
			InputSHA:       hex.EncodeToString(inHash[:]),
			OrderLoras:     tc.loras,
			Opening:        openPath,
			OpeningSHA:     hex.EncodeToString(gen.OpeningHash[:]),
			Delivered:      delivPath,
			ReceiptFileSHA: hex.EncodeToString(gen.OutputHash[:]),
			Steps:          []uint64{sampled[0], sampled[1]},
			Positions:      []uint64{rawPos[0], rawPos[1]},
			Label:          tc.name,
			LoraDir:        loraBySHADir,
		}
		res, err := checker.Verify(vCtx, "illustrious-xl", vTask)
		cancel()
		if err != nil {
			t.Fatalf("%s Checker.Verify honest failed: %v", tc.name, err)
		}
		if res.Vote != "PASS" {
			t.Fatalf("%s expected honest PASS, got %+v", tc.name, res)
		}

		// Negative tamper test: flip 1 byte in opening file -> must vote FAIL (never error / VERIFIER_FAIL)!
		tampered := append([]byte(nil), recOpen...)
		tampered[len(tampered)-64] ^= 0x55
		tamperedPath := filepath.Join(workDir, tc.reqID+".bad.ivo")
		_ = os.WriteFile(tamperedPath, tampered, 0o600)
		badOpenSHA := sha256.Sum256(tampered)
		badTask := vTask
		badTask.Opening = tamperedPath
		badTask.OpeningSHA = hex.EncodeToString(badOpenSHA[:])
		vCtx2, cancel2 := context.WithTimeout(ctx, 180*time.Second)
		badRes, err := checker.Verify(vCtx2, "illustrious-xl", badTask)
		cancel2()
		if err != nil {
			t.Fatalf("%s Checker.Verify tampered returned error (VERIFIER_FAIL) instead of FAIL verdict: %v", tc.name, err)
		}
		if badRes.Vote != "FAIL" {
			t.Fatalf("%s expected tampered FAIL, got %+v", tc.name, badRes)
		}

		destroyed, err := client.DestroyStage(ctx, tc.reqID)
		if err != nil || !destroyed {
			t.Fatalf("%s DestroyStage: destroyed=%v err=%v", tc.name, destroyed, err)
		}

		report = append(report, caseSummary{
			Name:             tc.name,
			RequestID:        tc.reqID,
			AnchorRoot:       hex.EncodeToString(root[:]),
			OpeningBytes:     gen.OpeningSizeBytes,
			FileBytes:        len(recOut),
			SampledSteps:     []uint64{sampled[0], sampled[1]},
			HonestVote:       res.Vote,
			TamperedVote:     badRes.Vote,
			TamperedReason:   badRes.Reason,
			StageDestroyedOK: destroyed,
		})
	}

	if outReport := os.Getenv("P1_GO_E2E_REPORT_OUT"); outReport != "" {
		rawOut, _ := json.MarshalIndent(report, "", "  ")
		_ = os.WriteFile(outReport, append(rawOut, '\n'), 0o644)
	}
}

func formatUint(v uint64) string {
	var buf [24]byte
	i := len(buf)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		buf[i] = byte('0' + (v % 10))
		v /= 10
	}
	return string(buf[i:])
}
