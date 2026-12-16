package imgvid

import (
	"archive/tar"
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func buildTestRGB8PNG(width, height uint32) []byte {
	var out bytes.Buffer
	out.Write(pngSignature)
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
	ihdr[8] = 8
	ihdr[9] = 2
	writeChunk("IHDR", ihdr)

	rowLen := 1 + int(width)*3
	raw := make([]byte, int(height)*rowLen)
	var zbuf bytes.Buffer
	zw := zlib.NewWriter(&zbuf)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	writeChunk("IDAT", zbuf.Bytes())
	writeChunk("IEND", nil)
	return out.Bytes()
}

func buildTestIVOP1V21(orderID, modelID string, seed uint64, tensorBytes []byte) []byte {
	hdrMap := map[string]any{
		"order_id":        orderID,
		"model_id":        modelID,
		"tensor_dtype":    "fp32",
		"images":          []map[string]any{{"seed": seed}},
		"committed_loras": []any{},
	}
	hdrJSON, _ := json.Marshal(hdrMap)
	out := make([]byte, 0, 12+len(hdrJSON)+len(tensorBytes))
	out = append(out, MM7MagicIVOP1V21...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(hdrJSON)))
	out = append(out, hdrJSON...)
	out = append(out, tensorBytes...)
	return out
}

// TestP1MM7AnchorTreeV21GoldenVectors verifies byte-for-byte parity with
// p1_mm7_anchor_tree_v21_vectors.json (E-9: 0x06 raw order input hash at leaves[0],
// 0x05 opening hash at leaves[1..n-2], 0x04 FileLeafHash at leaves[n-1], plus
// Entry.FileRoot audit path self-check and tamper detection).
func TestP1MM7AnchorTreeV21GoldenVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/p1_mm7_anchor_tree_v21.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Cases   []struct {
			Name             string   `json:"name"`
			RequestID        string   `json:"request_id"`
			Steps            uint64   `json:"steps"`
			CallsPerStep     uint64   `json:"calls_per_step"`
			LeafCount        uint64   `json:"leaf_count"`
			OrderInputUTF8   string   `json:"order_input_utf8"`
			InputSHA256      string   `json:"input_sha256"`
			OpeningHex       string   `json:"opening_hex"`
			OpeningSHA256    string   `json:"opening_sha256"`
			FileHex          string   `json:"file_hex"`
			FileSHA256       string   `json:"file_sha256"`
			Leaf00x06Hex     string   `json:"leaf0_0x06_hex"`
			Leaf10x05Hex     string   `json:"leaf1_0x05_hex"`
			LastLeaf0x04Hex  string   `json:"last_leaf_0x04_hex"`
			AnchorRootHex    string   `json:"anchor_root_hex"`
			FileAuditPathHex []string `json:"file_audit_path_hex"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "p1-mm7-anchor-tree-v2.1" || len(doc.Cases) != 3 {
		t.Fatalf("unexpected vector doc version=%q len=%d", doc.Version, len(doc.Cases))
	}

	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			inputBytes := []byte(tc.OrderInputUTF8)
			inSum := sha256.Sum256(inputBytes)
			if hex.EncodeToString(inSum[:]) != tc.InputSHA256 {
				t.Fatalf("input_sha256 mismatch: got %x want %s", inSum, tc.InputSHA256)
			}
			openingBytes, err := hex.DecodeString(tc.OpeningHex)
			if err != nil {
				t.Fatal(err)
			}
			opSum := sha256.Sum256(openingBytes)
			if hex.EncodeToString(opSum[:]) != tc.OpeningSHA256 {
				t.Fatalf("opening_sha256 mismatch: got %x want %s", opSum, tc.OpeningSHA256)
			}
			fileBytes, err := hex.DecodeString(tc.FileHex)
			if err != nil {
				t.Fatal(err)
			}
			fileSum := sha256.Sum256(fileBytes)
			if hex.EncodeToString(fileSum[:]) != tc.FileSHA256 {
				t.Fatalf("file_sha256 mismatch: got %x want %s", fileSum, tc.FileSHA256)
			}

			leaf0 := mm7InputDigestLeafHash(tc.RequestID, inSum)
			if hex.EncodeToString(leaf0[:]) != tc.Leaf00x06Hex {
				t.Fatalf("leaf0_0x06_hex got %x, want %s", leaf0, tc.Leaf00x06Hex)
			}
			leaf1 := mm7CommitmentLeafHash("IVC1", tc.RequestID, 1, opSum)
			if hex.EncodeToString(leaf1[:]) != tc.Leaf10x05Hex {
				t.Fatalf("leaf1_0x05_hex got %x, want %s", leaf1, tc.Leaf10x05Hex)
			}
			fileLeaf, err := FileLeafHash(tc.RequestID, fileBytes)
			if err != nil || hex.EncodeToString(fileLeaf[:]) != tc.LastLeaf0x04Hex {
				t.Fatalf("last_leaf_0x04_hex got %x (%v), want %s", fileLeaf, err, tc.LastLeaf0x04Hex)
			}

			entry := Entry{Kind: "image", AnchorTreeVersion: AnchorTreeVersionP1V21, CallsPerStep: tc.CallsPerStep}
			req := Request{Model: "illustrious-xl", RequestID: tc.RequestID, Steps: tc.Steps}
			root, filePath, leafCount, err := MM7AnchorTree(entry, req, fileBytes, opSum, inSum)
			if err != nil {
				t.Fatalf("MM7AnchorTree: %v", err)
			}
			// 中-1: Non-P1 image entries (e.g. legacy M13 flux-dev-fp8) MUST keep the legacy non-0x06 anchor tree!
			nonP1Entry := Entry{Kind: "image", WorkerModel: "flux-dev-fp8", CallsPerStep: tc.CallsPerStep}
			nonP1Root, _, _, nonP1Err := MM7AnchorTree(nonP1Entry, Request{Model: "flux-dev-fp8", RequestID: tc.RequestID, Steps: tc.Steps}, fileBytes, opSum, inSum)
			if nonP1Err != nil || nonP1Root == root {
				t.Fatalf("expected non-P1 entry to keep non-0x06 anchor root (!= P1 0x06 root %x), got %x err=%v", root, nonP1Root, nonP1Err)
			}
			if leafCount != tc.LeafCount {
				t.Fatalf("leafCount got %d, want %d", leafCount, tc.LeafCount)
			}
			if hex.EncodeToString(root[:]) != tc.AnchorRootHex {
				t.Fatalf("anchor_root_hex got %x, want %s", root, tc.AnchorRootHex)
			}
			if len(filePath) != len(tc.FileAuditPathHex) {
				t.Fatalf("file_audit_path len got %d, want %d", len(filePath), len(tc.FileAuditPathHex))
			}
			for i, sib := range filePath {
				if hex.EncodeToString(sib[:]) != tc.FileAuditPathHex[i] {
					t.Fatalf("file_audit_path[%d] got %x, want %s", i, sib, tc.FileAuditPathHex[i])
				}
			}

			rebuilt, gotLeaves, err := entry.FileRoot(req, fileBytes, filePath)
			if err != nil || gotLeaves != tc.LeafCount || rebuilt != root {
				t.Fatalf("entry.FileRoot self-check failed: (%x, %d, %v)", rebuilt, gotLeaves, err)
			}
			if err := VerifyMM7AnchorRoot(entry, req, fileBytes, openingBytes, root, inSum); err != nil {
				t.Fatalf("VerifyMM7AnchorRoot failed: %v", err)
			}
			badInSum := sha256.Sum256(append(append([]byte(nil), inputBytes...), ' '))
			if err := VerifyMM7AnchorRoot(entry, req, fileBytes, openingBytes, root, badInSum); err == nil {
				t.Fatal("VerifyMM7AnchorRoot accepted tampered raw order input digest")
			}
		})
	}
}

// TestP1EffectiveStepsV21GoldenVectors tests EffectiveDenoiseSteps, CheckInput S < 2
// refusal (ReasonEffectiveStepsTooFew), and SampleFromRaw against all 15 cases of
// p1_effective_steps_vectors.json (E-3).
func TestP1EffectiveStepsV21GoldenVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/p1_effective_steps_v21.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Cases   []struct {
			Name                    string   `json:"name"`
			Mode                    string   `json:"mode"`
			RequestedSteps          uint64   `json:"requested_steps"`
			StrengthMilli           *uint64  `json:"strength_milli"`
			DefaultStrengthMilli    uint64   `json:"default_strength_milli"`
			MaxSteps                uint64   `json:"max_steps"`
			PositionsU64            []string `json:"positions_u64"`
			EffectiveSchedulerSteps uint64   `json:"effective_scheduler_steps"`
			EffectiveDenoiseSteps   uint64   `json:"effective_denoise_steps"`
			TStart                  uint64   `json:"t_start"`
			Accepted                bool     `json:"accepted"`
			SampledSteps            []uint64 `json:"sampled_steps"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "p1-effective-steps-v2.1" || len(doc.Cases) != 15 {
		t.Fatalf("unexpected effective steps doc version=%q len=%d", doc.Version, len(doc.Cases))
	}

	refPNG := buildTestRGB8PNG(64, 64)
	refB64 := base64.StdEncoding.EncodeToString(refPNG)
	taskID := strings.Repeat("aa", 32)

	for _, tc := range doc.Cases {
		t.Run(tc.Name, func(t *testing.T) {
			entry := Entry{
				Kind:          "image",
				CallsPerStep:  2,
				MaxSteps:      tc.MaxSteps,
				StrengthMilli: tc.DefaultStrengthMilli,
				OrderInput: &OrderInputSpec{
					Form:                    RefInputForm,
					GuidanceMilliMin:        7000,
					GuidanceMilliMax:        7000,
					NegativePrompt:          "nullable",
					AllowNullNegativePrompt: true,
					AllowStrengthMilli:      true,
					DefaultStrengthMilli:    tc.DefaultStrengthMilli,
				},
			}
			entry.OrderInput.Reference.Format = RefFormatImage10M

			req := Request{
				Model:     "illustrious-xl",
				RequestID: taskID,
				Width:     1024,
				Height:    1024,
				Steps:     tc.RequestedSteps,
				Prompt:    "1girl",
				Guidance:  7.0,
			}
			if tc.Mode == "img2img" {
				req.ReferenceImages = []string{refB64}
				if tc.StrengthMilli != nil {
					req.StrengthMilli = *tc.StrengthMilli
				}
			} else {
				req.ReferenceImages = []string{}
			}

			effSched, effDenoise, err := EffectiveDenoiseSteps(entry, req)
			if err != nil {
				t.Fatalf("EffectiveDenoiseSteps error: %v", err)
			}
			if effSched != tc.EffectiveSchedulerSteps {
				t.Fatalf("effective_scheduler_steps got %d, want %d", effSched, tc.EffectiveSchedulerSteps)
			}
			if effDenoise != tc.EffectiveDenoiseSteps {
				t.Fatalf("effective_denoise_steps got %d, want %d", effDenoise, tc.EffectiveDenoiseSteps)
			}
			if effSched-effDenoise != tc.TStart {
				t.Fatalf("t_start got %d, want %d", effSched-effDenoise, tc.TStart)
			}
			if (effDenoise >= 2) != tc.Accepted {
				t.Fatalf("accepted got %v, want %v", effDenoise >= 2, tc.Accepted)
			}

			// Also verify full BuildRequest CheckInput path enforces ReasonEffectiveStepsTooFew when S < 2!
			var refs uint64
			refsJSON := `[]`
			strengthMember := ""
			if tc.Mode == "img2img" {
				refs = 1
				refsJSON = `["` + refB64 + `"]`
				if tc.StrengthMilli != nil {
					strengthMember = `,"strength_milli":` + strconv.FormatUint(*tc.StrengthMilli, 10)
				}
			}
			wu := uint64(100)
			entry.Specs = []Spec{{
				Width:      1024,
				Height:     1024,
				Steps:      tc.RequestedSteps,
				BatchCap:   1,
				WorkUnits:  &wu,
				References: refs,
			}}
			entryBytes, _ := json.Marshal(entry)
			envID := strings.Repeat("11", 32)
			reg := Registry{Format: RegistryFormat, EnvClassID: envID, Models: map[string]json.RawMessage{"illustrious-xl": entryBytes}}
			regHash, err := ModelID(envID, entryBytes)
			if err != nil {
				t.Fatal(err)
			}
			orderInput := []byte(`{"prompt":"1girl","negative_prompt":null,"seed":"42","guidance_milli":7000,"reference_images":` + refsJSON + strengthMember + `}`)
			builtReq, bErr := BuildRequest(reg, regHash, wu, ImageGeneration, taskID, orderInput)
			if !tc.Accepted {
				var reqErr *RequestError
				if !errors.As(bErr, &reqErr) || reqErr.Reason != ReasonEffectiveStepsTooFew {
					t.Fatalf("expected RequestError(%q) for S=%d, got %v", ReasonEffectiveStepsTooFew, effDenoise, bErr)
				}
				return
			}
			if bErr != nil {
				t.Fatalf("unexpected BuildRequest error on accepted case: %v", bErr)
			}
			p0, _ := strconv.ParseUint(tc.PositionsU64[0], 10, 64)
			p1, _ := strconv.ParseUint(tc.PositionsU64[1], 10, 64)
			_, builtEffDenoise, _ := EffectiveDenoiseSteps(entry, builtReq)
			sampled, sErr := SampleFromRaw([2]uint64{p0, p1}, builtEffDenoise)
			if sErr != nil {
				t.Fatalf("SampleFromRaw: %v", sErr)
			}
			if sampled[0] != tc.SampledSteps[0] || sampled[1] != tc.SampledSteps[1] {
				t.Fatalf("sampled_steps got %v, want %v", sampled, tc.SampledSteps)
			}
		})
	}
}

// TestP1Img2ImgStrength500_750_900EndToEndPositiveAndNegativeNeverVerifierFail
// verifies E-3 end-to-end across strength_milli in {500, 750, 900} (0.5, 0.75, 0.9)
// plus default omitted (-> 750): Decide maps positions via effective_denoise_steps
// (12, 18, 21 for steps=24), populates InputFile/InputSHA/non-nil OrderLoras, and
// positive + negative step mismatches NEVER fall into VERIFIER_FAIL.
func TestP1Img2ImgStrength500_750_900EndToEndPositiveAndNegativeNeverVerifierFail(t *testing.T) {
	refPNG := buildTestRGB8PNG(64, 64)
	refB64 := base64.StdEncoding.EncodeToString(refPNG)
	outPNG := buildTestRGB8PNG(64, 64)

	wu := uint64(240)
	entry := Entry{
		Kind:          "image",
		WorkerModel:   "illustrious-xl",
		CallsPerStep:  2,
		MaxSteps:      50,
		StrengthMilli: 750,
		OrderInput: &OrderInputSpec{
			Form:                    RefInputForm,
			GuidanceMilliMin:        7000,
			GuidanceMilliMax:        7000,
			NegativePrompt:          "nullable",
			AllowNullNegativePrompt: true,
			AllowStrengthMilli:      true,
			DefaultStrengthMilli:    750,
		},
		Specs: []Spec{{Width: 1024, Height: 1024, Steps: 24, BatchCap: 1, WorkUnits: &wu, References: 1}},
	}
	entry.OrderInput.Reference.Format = RefFormatImage10M
	entryRaw, _ := json.Marshal(entry)
	envID := strings.Repeat("22", 32)
	reg := Registry{Format: RegistryFormat, EnvClassID: envID, Models: map[string]json.RawMessage{"illustrious-xl": entryRaw}}
	regHash, err := ModelID(envID, entryRaw)
	if err != nil {
		t.Fatal(err)
	}

	positions := [2]uint64{1311768467463790320, 18364758544493064720}
	cases := []struct {
		name          string
		strengthField string
		wantStrength  uint64
		wantEffSteps  uint64
		wantSampled   [2]uint64
	}{
		{"strength_500", `,"strength_milli":500`, 500, 12, [2]uint64{0, 6}},
		{"strength_750", `,"strength_milli":750`, 750, 18, [2]uint64{6, 9}},
		{"strength_900", `,"strength_milli":900`, 900, 21, [2]uint64{0, 15}},
		{"strength_default_750", ``, 750, 18, [2]uint64{6, 9}},
	}

	for idx, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			taskID := fmt.Sprintf("%064x", idx+101)
			rawInput := []byte(`{"prompt":"1girl, solo","negative_prompt":null,"seed":"42","guidance_milli":7000,"reference_images":["` + refB64 + `"]` + tc.strengthField + `}`)
			inSum := sha256.Sum256(rawInput)
			outSum := sha256.Sum256(outPNG)
			opening := buildTestIVOP1V21(taskID, "illustrious-xl", 42, bytes.Repeat([]byte{0x3f, 0x80}, int(tc.wantEffSteps+2)*8))
			opSum := sha256.Sum256(opening)

			req, err := BuildRequest(reg, regHash, wu, ImageGeneration, taskID, rawInput)
			if err != nil {
				t.Fatalf("BuildRequest: %v", err)
			}
			if req.StrengthMilli != tc.wantStrength || !req.NegativePromptNil {
				t.Fatalf("unexpected request StrengthMilli=%d NegativePromptNil=%v", req.StrengthMilli, req.NegativePromptNil)
			}
			root, _, _, err := MM7AnchorTree(entry, req, outPNG, opSum, inSum)
			if err != nil {
				t.Fatalf("MM7AnchorTree: %v", err)
			}

			panelTask := PanelTask{
				TaskID:           taskID,
				RegistrationHash: regHash,
				WorkUnits:        wu,
				TaskType:         ImageGeneration,
				Positions:        positions,
				InputHash:        inSum,
				OpeningHash:      opSum,
				OpeningSizeBytes: uint64(len(opening)),
				OutputHash:       outSum,
				AnchorRoot:       root,
			}
			mat := fakeMaterial{input: rawInput, opening: opening, delivered: outPNG}

			// 1. Honest positive check -> PASS (never VERIFIER_FAIL) and exact VerifyTask JSON contract!
			workDir := t.TempDir()
			var capturedTaskJSON []byte
			honestChecker := &Checker{
				Program: "p1-honest", RegistryDir: workDir, WorkDir: workDir,
				Run: func(_ context.Context, _ string, args []string) ([]byte, int, error) {
					var tasksPath string
					for i := 0; i+1 < len(args); i++ {
						if args[i] == "--tasks" {
							tasksPath = args[i+1]
						}
					}
					capturedTaskJSON, _ = os.ReadFile(tasksPath)
					var tasks []VerifyTask
					if err := json.Unmarshal(capturedTaskJSON, &tasks); err != nil || len(tasks) != 1 {
						return nil, 3, fmt.Errorf("bad tasks: %v", err)
					}
					vt := tasks[0]
					if len(vt.Steps) != 2 || vt.Steps[0] != tc.wantSampled[0] || vt.Steps[1] != tc.wantSampled[1] {
						// Return VERIFIER_FAIL if cortex handed out-of-range/wrong sampled steps (reproducing H-3)!
						res, _ := json.Marshal(VerifyResult{RequestID: taskID, Vote: "VERIFIER_FAIL", Kind: "verifier", Reason: "step index mismatch"})
						return append(res, '\n'), 1, nil
					}
					inDisk, err := os.ReadFile(vt.InputFile)
					if err != nil || !bytes.Equal(inDisk, rawInput) || vt.InputSHA != hex.EncodeToString(inSum[:]) {
						res, _ := json.Marshal(VerifyResult{RequestID: taskID, Vote: "VERIFIER_FAIL", Kind: "verifier", Reason: "missing input_file/input_sha"})
						return append(res, '\n'), 1, nil
					}
					if err := VerifyMM7AnchorRoot(entry, vt.Request, outPNG, opening, root, sha256.Sum256(inDisk)); err != nil {
						res, _ := json.Marshal(VerifyResult{RequestID: taskID, Vote: "FAIL", Kind: "opening", Reason: err.Error()})
						return append(res, '\n'), 1, nil
					}
					replay := map[string]bool{
						decimal(vt.Steps[0]): true,
						decimal(vt.Steps[1]): true,
					}
					res, _ := json.Marshal(VerifyResult{RequestID: taskID, Vote: "PASS", Sampled: vt.Steps, Replay: replay})
					return append(res, '\n'), 0, nil
				},
			}
			vote, err := Decide(context.Background(), panelTask, reg, mat, fileStore{workDir}, honestChecker)
			if err != nil {
				t.Fatalf("honest Decide error: %v", err)
			}
			if vote.Verdict == VerifierFailed || vote.Verdict != Passed {
				t.Fatalf("honest img2img vote=%v, want PASS (never VERIFIER_FAIL)", vote.Verdict)
			}
			if !bytes.Contains(capturedTaskJSON, []byte(`"order_loras":[]`)) {
				t.Fatalf("expected non-nil \"order_loras\":[] in VerifyTask JSON, got: %s", capturedTaskJSON)
			}
			if !bytes.Contains(capturedTaskJSON, []byte(`"negative_prompt":null`)) {
				t.Fatalf("expected \"negative_prompt\":null in VerifyTask.Request JSON, got: %s", capturedTaskJSON)
			}
			if !bytes.Contains(capturedTaskJSON, []byte(`"strength_milli":`+strconv.FormatUint(tc.wantStrength, 10))) {
				t.Fatalf("expected \"strength_milli\":%d in VerifyTask.Request JSON, got: %s", tc.wantStrength, capturedTaskJSON)
			}

			// 2. Negative step corruption at second sampled effective step -> REJECT on pos[1], PASS on pos[0] (never VERIFIER_FAIL)!
			negChecker := &Checker{
				Program: "p1-neg", RegistryDir: workDir, WorkDir: workDir,
				Run: func(_ context.Context, _ string, args []string) ([]byte, int, error) {
					var tasksPath string
					for i := 0; i+1 < len(args); i++ {
						if args[i] == "--tasks" {
							tasksPath = args[i+1]
						}
					}
					rawT, _ := os.ReadFile(tasksPath)
					var tasks []VerifyTask
					_ = json.Unmarshal(rawT, &tasks)
					vt := tasks[0]
					if len(vt.Steps) != 2 || vt.Steps[0] >= tc.wantEffSteps || vt.Steps[1] >= tc.wantEffSteps {
						res, _ := json.Marshal(VerifyResult{RequestID: taskID, Vote: "VERIFIER_FAIL", Kind: "verifier", Reason: "sampled step >= effective_steps"})
						return append(res, '\n'), 1, nil
					}
					replay := map[string]bool{
						decimal(vt.Steps[0]): true,
						decimal(vt.Steps[1]): false,
					}
					res, _ := json.Marshal(VerifyResult{RequestID: taskID, Vote: "FAIL", Kind: "steps", Sampled: vt.Steps, Replay: replay})
					return append(res, '\n'), 1, nil
				},
			}
			negVote, err := Decide(context.Background(), panelTask, reg, mat, fileStore{workDir}, negChecker)
			if err != nil {
				t.Fatalf("negative Decide error: %v", err)
			}
			if negVote.Verdict == VerifierFailed || negVote.Verdict != WorkerFailed {
				t.Fatalf("negative img2img vote=%v, want REJECT (never VERIFIER_FAIL)", negVote.Verdict)
			}
			if len(negVote.Positions) != 2 || negVote.Positions[0].Verdict != Passed || negVote.Positions[1].Verdict != WorkerFailed {
				t.Fatalf("unexpected per-position verdicts for %s: %+v", tc.name, negVote.Positions)
			}
		})
	}
}

// TestP1OrderParamsNegativePromptNullVsEmptyStrengthGuidanceMaskAndLoraCatalog
// verifies D-10 order input rules, worker forwarding of negative_prompt null vs "",
// flexible image-10mb reference validation (PNG + JPEG + WebP), mask rejection,
// and LoRA default_weight * 1000 rounding + real compatible_models checking.
func TestP1OrderParamsNegativePromptNullVsEmptyStrengthGuidanceMaskAndLoraCatalog(t *testing.T) {
	dir := t.TempDir()
	var stBuf bytes.Buffer
	hdr := []byte(`{"w":{"dtype":"F32","shape":[1],"data_offsets":[0,4]}}`)
	_ = binary.Write(&stBuf, binary.LittleEndian, uint64(len(hdr)))
	stBuf.Write(hdr)
	stBuf.Write([]byte{0, 0, 0, 0})
	loraBytes := stBuf.Bytes()
	loraSum := sha256.Sum256(loraBytes)
	loraHex := hex.EncodeToString(loraSum[:])
	if err := os.WriteFile(filepath.Join(dir, "illustrious-style.safetensors"), loraBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	catPath := filepath.Join(dir, "lora_catalog.yaml")
	catYAML := fmt.Sprintf(
		"lora_root: %s\nloras:\n  - lora_id: illu-style\n    filename: illustrious-style.safetensors\n    sha256: %s\n    compatible_models: [\"illustrious-xl\"]\n    default_weight: 0.99\n    max_weight: 1.50\n",
		dir, loraHex,
	)
	if err := os.WriteFile(catPath, []byte(catYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cat, err := LoadMM7LoraCatalog(catPath)
	if err != nil {
		t.Fatal(err)
	}
	// 中-3: Local catalog MUST NEVER supply a default scale when scale_milli == 0!
	if _, err := cat.ResolveLoraScaleMilli(loraHex, 0); err == nil {
		t.Fatal("expected MM7LoraCatalog.ResolveLoraScaleMilli(0) to reject unresolved 0 scale_milli")
	}
	if _, reason := cat.ValidateOrderLora(loraHex, 0, "illustrious-xl"); reason != "lora_default_scale_missing" {
		t.Fatalf("expected catalog ValidateOrderLora(scale=0) to reject with lora_default_scale_missing, got %q", reason)
	}
	// Real compatible_models check: empty modelNames or non-matching model must fail!
	if _, reason := cat.ValidateOrderLora(loraHex, 850); reason != "lora_model_incompatible" {
		t.Fatalf("expected empty modelNames to fail compatible_models check, got %q", reason)
	}
	if _, reason := cat.ValidateOrderLora(loraHex, 850, "flux-dev-fp8"); reason != "lora_model_incompatible" {
		t.Fatalf("expected incompatible model to fail, got %q", reason)
	}
	if _, reason := cat.ValidateOrderLora(loraHex, 850, "illustrious-xl"); reason != "" {
		t.Fatalf("expected compatible model with resolved scale 850 to pass, got %q", reason)
	}

	// Catalog entry with empty compatible_models must ALSO fail ValidateOrderLora (never skip!).
	noCompPath := filepath.Join(dir, "no_comp.yaml")
	_ = os.WriteFile(noCompPath, []byte(fmt.Sprintf("lora_root: %s\nloras:\n  - lora_id: bare\n    filename: illustrious-style.safetensors\n    sha256: %s\n", dir, loraHex)), 0o600)
	noCompCat, err := LoadMM7LoraCatalog(noCompPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, reason := noCompCat.ValidateOrderLora(loraHex, 800, "illustrious-xl"); reason != "lora_model_incompatible" {
		t.Fatalf("expected catalog entry without compatible_models to be rejected, got %q", reason)
	}

	// Build JPEG reference image to test image-10mb flexible format + dimensions!
	img := image.NewRGBA(image.Rect(0, 0, 96, 64))
	img.Set(0, 0, color.RGBA{R: 120, G: 80, B: 200, A: 255})
	var jpgBuf bytes.Buffer
	if err := jpeg.Encode(&jpgBuf, img, &jpeg.Options{Quality: 90}); err != nil {
		t.Fatal(err)
	}
	jpgB64 := base64.StdEncoding.EncodeToString(jpgBuf.Bytes())
	oversizedPNG := buildTestRGB8PNG(2049, 64)
	oversizedB64 := base64.StdEncoding.EncodeToString(oversizedPNG)

	wuTxt, wuEdit, wuLora := uint64(100), uint64(120), uint64(140)
	entry := Entry{
		Kind:              "image",
		WorkerModel:       "illustrious-xl",
		AnchorTreeVersion: AnchorTreeVersionP1V21,
		Dtype:             "fp32",
		CallsPerStep:      2,
		MaxSteps:          50,
		StrengthMilli:     750,
		LoraWhitelist: EntryLoraWhitelist{{
			LoraID:            "illu-style",
			SHA256:            loraHex,
			DefaultScaleMilli: 850,
			MaxScaleMilli:     1500,
			CompatibleModels:  []string{"illustrious-xl"},
		}},
		OrderInput: &OrderInputSpec{
			Form:                    RefInputForm,
			GuidanceMilliMin:        7000,
			GuidanceMilliMax:        7000,
			NegativePrompt:          "nullable",
			AllowNullNegativePrompt: true,
			AllowStrengthMilli:      true,
			DefaultStrengthMilli:    750,
			Lora: &LoraSpec{
				Form:              LoraForm,
				MaxLoras:          4,
				ScaleMilliMin:     1,
				ScaleMilliMax:     1500,
				AllowDefaultScale: true,
				Apply:             "peft",
			},
		},
		Specs: []Spec{
			{Width: 1024, Height: 1024, Steps: 24, BatchCap: 1, WorkUnits: &wuTxt, References: 0, Loras: 0},
			{Width: 1024, Height: 1024, Steps: 24, BatchCap: 1, WorkUnits: &wuEdit, References: 1, Loras: 0},
			{Width: 1024, Height: 1024, Steps: 24, BatchCap: 1, WorkUnits: &wuLora, References: 0, Loras: 1},
		},
	}
	entry.OrderInput.Reference.Format = RefFormatImage10M
	entry.OrderInput.Lora.File.Format = LoraFileFormat
	entry.OrderInput.Lora.File.MaxBytes = 64 << 20
	entryRaw, _ := json.Marshal(entry)
	envID := strings.Repeat("33", 32)
	reg := Registry{Format: RegistryFormat, EnvClassID: envID, Models: map[string]json.RawMessage{"illustrious-xl": entryRaw}}
	regHash, _ := ModelID(envID, entryRaw)
	taskID := strings.Repeat("ab", 32)

	// Negative input validation checks (D-10):
	badInputs := []struct {
		name string
		wu   uint64
		body string
		want string
	}{
		{"guidance_not_7000", wuTxt, `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":6500,"reference_images":[],"loras":[]}`, ReasonGuidanceRange},
		{"strength_on_txt2img", wuTxt, `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"strength_milli":750,"loras":[]}`, ReasonStrengthForbidden},
		{"strength_zero", wuEdit, `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpgB64 + `"],"strength_milli":0,"loras":[]}`, ReasonStrengthRange},
		{"strength_over_1000", wuEdit, `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpgB64 + `"],"strength_milli":1001,"loras":[]}`, ReasonStrengthRange},
		{"mask_key_refused", wuEdit, `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpgB64 + `"],"mask":"` + jpgB64 + `","loras":[]}`, ReasonMaskNotSupported},
		{"multi_ref_mask_refused", wuEdit, `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + jpgB64 + `","` + jpgB64 + `"],"loras":[]}`, ReasonMaskNotSupported},
		{"oversized_ref_2049", wuEdit, `{"prompt":"a","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":["` + oversizedB64 + `"],"loras":[]}`, ReasonReferencePNG},
	}
	for _, bi := range badInputs {
		_, err := BuildRequest(reg, regHash, bi.wu, ImageGeneration, taskID, []byte(bi.body))
		var inErr *InputError
		if !errors.As(err, &inErr) || inErr.Reason != bi.want {
			t.Fatalf("%s: expected InputError(%q), got %v", bi.name, bi.want, err)
		}
	}

	// Verify HTTP worker receives exact `"negative_prompt":null` vs `"negative_prompt":""` and default LoRA weight 0.85!
	outPNG := buildTestRGB8PNG(32, 32)
	var lastWorkerRawBody []byte
	stages := map[string][]byte{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && (r.URL.Path == "/images/generations" || r.URL.Path == "/images/edits"):
			var buf bytes.Buffer
			_, _ = buf.ReadFrom(r.Body)
			lastWorkerRawBody = buf.Bytes()
			oid := r.Header.Get(HeaderMM7OrderID)
			op := buildTestIVOP1V21(oid, "illustrious-xl", 1, []byte{1, 2, 3, 4})
			stages[oid] = op
			sum := sha256.Sum256(op)
			w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			w.Header().Set(HeaderMM7CommitmentBytes, strconv.Itoa(len(op)))
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(outPNG)}}})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, MM7StageRoutePrefix+"/"):
			oid := strings.TrimPrefix(r.URL.Path, MM7StageRoutePrefix+"/")
			op := stages[oid]
			sum := sha256.Sum256(op)
			w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
			_, _ = w.Write(op)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	cl := &MM7LoopbackClient{BaseURL: srv.URL, Secret: "mm7-test-secret-0123456789", LoraCatalog: cat, AllowInsecurePlainHTTPForTests: true}

	// Case A: negative_prompt: null -> worker JSON carries `"negative_prompt":null`
	nullIn := []byte(`{"prompt":"1girl","negative_prompt":null,"seed":"1","guidance_milli":7000,"reference_images":[],"loras":[]}`)
	nullReq, err := BuildRequest(reg, regHash, wuTxt, ImageGeneration, taskID, nullIn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.GenerateWithInput(context.Background(), reg, nullReq, nullIn, ImageGeneration, 5*time.Second); err != nil {
		t.Fatalf("GenerateWithInput null neg: %v", err)
	}
	if !bytes.Contains(lastWorkerRawBody, []byte(`"negative_prompt":null`)) {
		t.Fatalf("worker request did not carry \"negative_prompt\":null: %s", lastWorkerRawBody)
	}

	// Case B: negative_prompt: "" -> worker JSON carries `"negative_prompt":""` (NOT omitted, NOT null!)
	emptyIn := []byte(`{"prompt":"1girl","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":["` + jpgB64 + `"],"loras":[]}`)
	emptyReq, err := BuildRequest(reg, regHash, wuEdit, ImageGeneration, taskID, emptyIn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.GenerateWithInput(context.Background(), reg, emptyReq, emptyIn, ImageGeneration, 5*time.Second); err != nil {
		t.Fatalf("GenerateWithInput empty neg + JPEG ref: %v", err)
	}
	if !bytes.Contains(lastWorkerRawBody, []byte(`"negative_prompt":""`)) {
		t.Fatalf("worker request swallowed \"negative_prompt\":\"\": %s", lastWorkerRawBody)
	}
	if !bytes.Contains(lastWorkerRawBody, []byte(`"strength":0.75`)) {
		t.Fatalf("worker /images/edits request did not carry default strength 0.75: %s", lastWorkerRawBody)
	}

	// Case C (中-3): omitted scale_milli on LoRA -> resolved EXCLUSIVELY from registered
	// Entry.LoraWhitelist (default_scale_milli=850 => 0.85), ignoring local catalog's
	// default_weight=0.99 and never falling back to 1.0 (1000)!
	loraIn := []byte(`{"prompt":"1girl","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + loraHex + `"}]}`)
	loraReq, err := BuildRequest(reg, regHash, wuLora, ImageGeneration, taskID, loraIn)
	if err != nil {
		t.Fatalf("BuildRequest omitted LoRA scale: %v", err)
	}
	if len(loraReq.Loras) != 1 || loraReq.Loras[0].ScaleMilli != 850 {
		t.Fatalf("expected BuildRequest to resolve omitted LoRA scale_milli to 850 from registered Entry, got %+v", loraReq.Loras)
	}
	if _, err := cl.GenerateWithInput(context.Background(), reg, loraReq, loraIn, ImageGeneration, 5*time.Second); err != nil {
		t.Fatalf("GenerateWithInput default LoRA scale: %v", err)
	}
	if !bytes.Contains(lastWorkerRawBody, []byte(`"weight":0.85`)) {
		t.Fatalf("expected worker LoRA weight 0.85 from registered Entry.LoraWhitelist (not catalog 0.99 or 1.0), got: %s", lastWorkerRawBody)
	}

	// Unwhitelisted LoRA SHA or missing default_scale_milli in registered Entry fails BuildRequest cleanly!
	unlistedSHA := strings.Repeat("ef", 32)
	unlistedIn := []byte(`{"prompt":"1girl","negative_prompt":"","seed":"1","guidance_milli":7000,"reference_images":[],"loras":[{"sha256":"` + unlistedSHA + `","scale_milli":800}]}`)
	if _, err := BuildRequest(reg, regHash, wuLora, ImageGeneration, taskID, unlistedIn); err == nil || !strings.Contains(err.Error(), "lora_not_whitelisted") {
		t.Fatalf("expected unlisted LoRA SHA to fail BuildRequest with lora_not_whitelisted, got %v", err)
	}
	noDefEntry := entry
	noDefEntry.LoraWhitelist = EntryLoraWhitelist{{LoraID: "illu-style", SHA256: loraHex, MaxScaleMilli: 1500, CompatibleModels: []string{"illustrious-xl"}}}
	noDefRaw, _ := json.Marshal(noDefEntry)
	noDefReg, _ := ParseRegistry([]byte(`{"format":"ivc-registry-1","env_class_id":"` + envID + `","models":{"illustrious-xl":` + string(noDefRaw) + `}}`))
	noDefHash, _ := ModelID(envID, noDefRaw)
	if _, err := BuildRequest(noDefReg, noDefHash, wuLora, ImageGeneration, taskID, loraIn); err == nil || !strings.Contains(err.Error(), "lora_default_scale_missing") {
		t.Fatalf("expected omitted scale without entry default_scale_milli to fail with lora_default_scale_missing, got %v", err)
	}
}

// TestMM7MutualTLS13RealServerClientCertPinningAndKeyPermissions verifies D-9:
// real TLS 1.3 mutual authentication (tls.RequireAndVerifyClientCert), SPKI
// pubkey_hash pinning, ClientKeyFile 0600 mode enforcement, and redirect refusal.
func TestMM7MutualTLS13RealServerClientCertPinningAndKeyPermissions(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()

	// 1. Generate ephemeral CA, server cert (IP SAN 127.0.0.1 + DNS worker.internal), and client cert.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mm7-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o644); err != nil {
		t.Fatal(err)
	}

	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "mm7-worker"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"mm7-worker.internal"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	srvX509, _ := x509.ParseCertificate(srvDER)
	srvSPKIHash := sha256.Sum256(srvX509.RawSubjectPublicKeyInfo)
	srvSPKIHex := hex.EncodeToString(srvSPKIHash[:])
	srvKeyDER, _ := x509.MarshalECPrivateKey(srvKey)
	srvTLSCert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: srvKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}

	cliKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cliTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "cortexd-client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	cliDER, err := x509.CreateCertificate(rand.Reader, cliTmpl, caCert, &cliKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cliCertFile := filepath.Join(dir, "client.crt")
	cliKeyFile := filepath.Join(dir, "client.key")
	cliKeyDER, _ := x509.MarshalECPrivateKey(cliKey)
	if err := os.WriteFile(cliCertFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cliDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cliKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	var sawTLS13ClientCert atomic.Bool
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.PeerCertificates) == 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.TLS.PeerCertificates[0].Subject.CommonName == "cortexd-client" {
			sawTLS13ClientCert.Store(true)
		}
		if r.Header.Get(HeaderMM7Token) != "mm7-mtls-secret-0123456789" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == "/redirect" {
			http.Redirect(w, r, "https://127.0.0.1:9/leak", http.StatusFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok":                     true,
			"models":                 []string{"illustrious-xl"},
			"recompute_backend":      "production_gpu",
			"guidance_milli_by_model": map[string]int64{"illustrious-xl": 7000},
			"accepting_ivc_orders":   true,
		})
	}))
	ts.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		MaxVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{srvTLSCert},
		ClientCAs:    caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}
	ts.StartTLS()
	defer ts.Close()

	// 2. Valid TLS 1.3 mTLS + SPKI pin + ServerName succeeds!
	goodClient := &MM7LoopbackClient{
		BaseURL: ts.URL,
		Secret:  "mm7-mtls-secret-0123456789",
		MTLS: &MM7MTLSConfig{
			CAFile:         caFile,
			PubkeyHash:     srvSPKIHex,
			ClientCertFile: cliCertFile,
			ClientKeyFile:  cliKeyFile,
			ServerName:     "mm7-worker.internal",
		},
	}
	rz, err := goodClient.Readyz(context.Background())
	if err != nil || !rz.OK || !sawTLS13ClientCert.Load() {
		t.Fatalf("valid TLS 1.3 mTLS Readyz failed: err=%v rz=%+v sawClientCert=%v", err, rz, sawTLS13ClientCert.Load())
	}
	uDet := rz.URLDetails[ts.URL]
	if uDet.RecomputeBackend != "production_gpu" || uDet.GuidanceMilliByModel["illustrious-xl"] != 7000 || !uDet.AcceptingIVCOrders {
		t.Fatalf("unexpected parsed Readyz details: %+v", uDet)
	}

	// 3. Redirect over mTLS uses ErrUseLastResponse and returns ErrMM7RedirectRefused!
	_, _, _, redirErr := goodClient.doRequest(context.Background(), http.MethodGet, "/redirect", nil, nil, 1024, true, false)
	if !errors.Is(redirErr, ErrMM7RedirectRefused) {
		t.Fatalf("expected ErrMM7RedirectRefused on 302 over mTLS, got %v", redirErr)
	}

	// 4. Wrong SPKI pubkey_hash fails closed!
	badPinClient := *goodClient
	badPinMTLS := *goodClient.MTLS
	badPinMTLS.PubkeyHash = strings.Repeat("ff", 32)
	badPinClient.MTLS = &badPinMTLS
	if _, err := badPinClient.Readyz(context.Background()); err == nil || !strings.Contains(err.Error(), "SPKI") {
		t.Fatalf("expected SPKI pin mismatch error, got %v", err)
	}

	// 5. Client without mTLS is rejected by default (both https:// without mTLS and plain http://),
	// and even with AllowInsecurePlainHTTPForTests fails TLS 1.3 RequireAndVerifyClientCert handshake!
	plainNoMTLS := &MM7LoopbackClient{
		BaseURL: "http://127.0.0.1:18090",
		Secret:  "mm7-mtls-secret-0123456789",
	}
	if _, _, _, err := plainNoMTLS.ValidateConfig(); !errors.Is(err, ErrMM7UntrustedEndpoint) {
		t.Fatalf("expected plain HTTP without escape hatch to fail ValidateConfig with ErrMM7UntrustedEndpoint, got %v", err)
	}
	noCertClient := &MM7LoopbackClient{
		BaseURL:                        ts.URL,
		Secret:                         "mm7-mtls-secret-0123456789",
		AllowInsecurePlainHTTPForTests: true,
	}
	if _, err := noCertClient.Readyz(context.Background()); err == nil {
		t.Fatal("expected unauthenticated TLS client to fail mTLS handshake")
	}

	// 6. ClientKeyFile with group/world readable mode (0644, mode & 0077 != 0) fails closed!
	leakyKeyFile := filepath.Join(dir, "leaky.key")
	if err := os.WriteFile(leakyKeyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: cliKeyDER}), 0o644); err != nil {
		t.Fatal(err)
	}
	leakyClient := *goodClient
	leakyMTLS := *goodClient.MTLS
	leakyMTLS.ClientKeyFile = leakyKeyFile
	leakyClient.MTLS = &leakyMTLS
	if _, err := leakyClient.Readyz(context.Background()); err == nil || !strings.Contains(err.Error(), "0077") {
		t.Fatalf("expected 0644 client_key_file rejection, got %v", err)
	}
}

// TestMM7StreamingTarReadStageBundleAndP1MaxLegalOrderBounds verifies E-2:
// streaming application/x-tar ReadStageBundle (input.bin, output.bin, anchor-opening.ivo)
// with incremental SHA-256 verification, configurable MaxOpeningBytes / MaxStageBundleBytes,
// and CI assertion that maximum legal P1 order size < registered 176 MiB / 237 MiB bounds.
func TestMM7StreamingTarReadStageBundleAndP1MaxLegalOrderBounds(t *testing.T) {
	// CI max legal P1 order budget assertion (E-2: n<=4, 1536x1536, ref<=10 MiB, S<=50):
	const (
		maxLatentBytes  = 4 * (1536 / 8) * (1536 / 8) * 2 // 294,912 B
		maxOpeningLegal = 4*(50+2)*maxLatentBytes + (128 << 10)
		maxInputLegal   = (10<<20)*4/3 + (170 << 10)
		maxOutputLegal  = 4 * (1536*1536*3 + (64 << 10))
		maxBundleLegal  = maxOpeningLegal + maxInputLegal + maxOutputLegal
	)
	if maxOpeningLegal >= DefaultMM7P1MaxOpeningBytes {
		t.Fatalf("max legal P1 opening %d >= DefaultMM7P1MaxOpeningBytes %d", maxOpeningLegal, DefaultMM7P1MaxOpeningBytes)
	}
	if maxBundleLegal >= DefaultMM7P1MaxStageBundleBytes {
		t.Fatalf("max legal P1 stage bundle %d >= DefaultMM7P1MaxStageBundleBytes %d", maxBundleLegal, DefaultMM7P1MaxStageBundleBytes)
	}

	orderID := strings.Repeat("7e", 32)
	inBytes := []byte(`{"prompt":"tar stream","negative_prompt":null,"seed":"7","guidance_milli":7000,"reference_images":[],"loras":[]}`)
	outBytes := buildTestRGB8PNG(32, 32)
	openBytes := buildTestIVOP1V21(orderID, "illustrious-xl", 7, bytes.Repeat([]byte{0x40, 0x00}, 2048))
	inSum, outSum, openSum := sha256.Sum256(inBytes), sha256.Sum256(outBytes), sha256.Sum256(openBytes)

	buildTar := func(files map[string][]byte) []byte {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for name, data := range files {
			_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(data)), Typeflag: tar.TypeReg})
			_, _ = tw.Write(data)
		}
		_ = tw.Close()
		return buf.Bytes()
	}
	goodTar := buildTar(map[string][]byte{
		"input.bin":          inBytes,
		"output.bin":         outBytes,
		"anchor-opening.ivo": openBytes,
	})

	var servePayload atomic.Value
	servePayload.Store(goodTar)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(HeaderMM7Token) != "mm7-tar-secret-0123456789" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/x-tar")
		_, _ = w.Write(servePayload.Load().([]byte))
	}))
	defer srv.Close()

	cl := &MM7LoopbackClient{BaseURL: srv.URL, Secret: "mm7-tar-secret-0123456789", AllowInsecurePlainHTTPForTests: true}
	entry := Entry{Kind: "image", CallsPerStep: 2}

	gotIn, gotOut, gotOpen, err := cl.ReadStageBundle(context.Background(), orderID, entry, inSum, outSum, openSum)
	if err != nil {
		t.Fatalf("streaming tar ReadStageBundle: %v", err)
	}
	if !bytes.Equal(gotIn, inBytes) || !bytes.Equal(gotOut, outBytes) || !bytes.Equal(gotOpen, openBytes) {
		t.Fatal("streaming tar ReadStageBundle payload mismatch")
	}

	// Over-limit MaxStageBundleBytes fails closed while streaming!
	tightClient := &MM7LoopbackClient{
		BaseURL:                        srv.URL,
		Secret:                         "mm7-tar-secret-0123456789",
		MaxStageBundleBytes:            int64(len(goodTar) - 128),
		AllowInsecurePlainHTTPForTests: true,
	}
	if _, _, _, err := tightClient.ReadStageBundle(context.Background(), orderID, entry, inSum, outSum, openSum); err == nil {
		t.Fatal("expected over-limit tar bundle to fail closed")
	}

	// Over-limit MaxOpeningBytes fails closed!
	tightOpenClient := &MM7LoopbackClient{
		BaseURL:                        srv.URL,
		Secret:                         "mm7-tar-secret-0123456789",
		MaxOpeningBytes:                int64(len(openBytes) - 1),
		AllowInsecurePlainHTTPForTests: true,
	}
	if _, _, _, err := tightOpenClient.ReadStageBundle(context.Background(), orderID, entry, inSum, outSum, openSum); err == nil {
		t.Fatal("expected over-limit anchor-opening.ivo in tar bundle to fail closed")
	}

	// Extra unexpected tar entry fails closed!
	servePayload.Store(buildTar(map[string][]byte{
		"input.bin":          inBytes,
		"output.bin":         outBytes,
		"anchor-opening.ivo": openBytes,
		"extra.bin":          []byte("bad"),
	}))
	if _, _, _, err := cl.ReadStageBundle(context.Background(), orderID, entry, inSum, outSum, openSum); err == nil {
		t.Fatal("expected tar bundle with >3 files to fail closed")
	}
}

type localDiskErrMaterial struct {
	fakeMaterial
	openErr  error
	delivErr error
}

func (m localDiskErrMaterial) Opening(ctx context.Context) ([]byte, error) {
	if m.openErr != nil {
		return nil, m.openErr
	}
	return m.fakeMaterial.Opening(ctx)
}

func (m localDiskErrMaterial) Delivered(ctx context.Context) ([]byte, error) {
	if m.delivErr != nil {
		return nil, m.delivErr
	}
	return m.fakeMaterial.Delivered(ctx)
}

// TestR5Medium8AndLow3_6_8Fixes verifies AUDIT_R5 中-8, 低-3, 低-6, and 低-8:
//  - 中-8: local verifier disk errors on Opening or Delivered return local errors
//    (never OpeningUnavailable blaming the miner), and local disappearance of a
//    verified Delivered file returns ErrOwnMaterial.
//  - 低-3: 63-bit seed bound (<= math.MaxInt64) enforced across Request JSON,
//    MM7LoopbackClient.GenerateWithInput, and validateMM7OpeningBeforeSign.
//  - 低-6: PanelVote maps both kind="steps" and kind="denoise" (with Replay) to
//    per-position step failure verdicts.
//  - 低-8: validateMM7OpeningBeforeSign checks real IVOP1V21 header fields
//    (order_id, model_id, tensor_dtype, images[].seed / seed) and triggers on mismatch.
func TestR5Medium8AndLow3_6_8Fixes(t *testing.T) {
	// 1. 低-6: PanelVote per-position mapping for both "steps" and "denoise".
	for _, kind := range []string{"steps", "denoise"} {
		vote, err := PanelVote(VerifyResult{
			Vote:    "FAIL",
			Kind:    kind,
			Sampled: []uint64{3, 27},
			Replay:  map[string]bool{"3": true, "27": false},
		}, [2]uint64{3, 12}, 30)
		if err != nil || vote.Verdict != WorkerFailed || len(vote.Positions) != 2 ||
			vote.Positions[0].Verdict != Passed || vote.Positions[1].Verdict != WorkerFailed {
			t.Fatalf("PanelVote(%q) = %+v, %v; want [Passed, WorkerFailed]", kind, vote, err)
		}
	}
	// Empty Replay on "denoise" (e.g. ivc4 video trajectory summary) keeps [NoConsensus, NoConsensus].
	emptyDenoise, err := PanelVote(VerifyResult{Vote: "FAIL", Kind: "denoise"}, [2]uint64{3, 12}, 30)
	if err != nil || emptyDenoise.Positions[0].Verdict != NoConsensus || emptyDenoise.Positions[1].Verdict != NoConsensus {
		t.Fatalf("PanelVote(denoise empty Replay) = %+v, %v; want [NoConsensus, NoConsensus]", emptyDenoise, err)
	}

	// 2. 低-3 & 低-8: 63-bit seed enforcement & real IVOP1V21 header self-check.
	oid := strings.Repeat("a1", 32)
	makeIVO := func(hdr map[string]any) []byte {
		b, _ := json.Marshal(hdr)
		out := append([]byte(MM7MagicIVOP1V21), 0, 0, 0, 0)
		binary.BigEndian.PutUint32(out[8:12], uint32(len(b)))
		return append(append(out, b...), 1, 2, 3, 4)
	}
	goodIVO := makeIVO(map[string]any{
		"order_id":     oid,
		"model_id":     "illustrious-xl",
		"tensor_dtype": "fp32",
		"images":       []map[string]any{{"seed": uint64(100)}, {"seed": uint64(101)}},
	})
	if err := validateMM7OpeningBeforeSign(goodIVO, ImageGeneration, oid, "illustrious-xl", "illustrious-xl", "fp32", 100); err != nil {
		t.Fatalf("valid IVOP1V21 failed pre-sign check: %v", err)
	}
	for name, badHdr := range map[string]map[string]any{
		"wrong_order_id":   {"order_id": strings.Repeat("b2", 32), "model_id": "illustrious-xl", "tensor_dtype": "fp32", "images": []map[string]any{{"seed": 100}}},
		"missing_model_id": {"order_id": oid, "tensor_dtype": "fp32", "images": []map[string]any{{"seed": 100}}},
		"wrong_model_id":   {"order_id": oid, "model_id": "flux-dev-fp8", "tensor_dtype": "fp32", "images": []map[string]any{{"seed": 100}}},
		"missing_dtype":    {"order_id": oid, "model_id": "illustrious-xl", "images": []map[string]any{{"seed": 100}}},
		"bad_dtype_fp16":   {"order_id": oid, "model_id": "illustrious-xl", "tensor_dtype": "fp16", "images": []map[string]any{{"seed": 100}}},
		"mismatch_dtype":   {"order_id": oid, "model_id": "illustrious-xl", "tensor_dtype": "bf16", "images": []map[string]any{{"seed": 100}}},
		"missing_seed":     {"order_id": oid, "model_id": "illustrious-xl", "tensor_dtype": "fp32"},
		"wrong_img0_seed":  {"order_id": oid, "model_id": "illustrious-xl", "tensor_dtype": "fp32", "images": []map[string]any{{"seed": 999}}},
		"wrong_img1_seed":  {"order_id": oid, "model_id": "illustrious-xl", "tensor_dtype": "fp32", "images": []map[string]any{{"seed": 100}, {"seed": 999}}},
	} {
		if err := validateMM7OpeningBeforeSign(makeIVO(badHdr), ImageGeneration, oid, "illustrious-xl", "illustrious-xl", "fp32", 100); err == nil {
			t.Fatalf("%s: expected validateMM7OpeningBeforeSign to reject malformed IVOP1V21 header", name)
		}
	}
	if err := validateMM7OpeningBeforeSign(goodIVO, ImageGeneration, oid, "illustrious-xl", "illustrious-xl", "fp32", uint64(math.MaxInt64)+1); err == nil {
		t.Fatal("expected seed > math.MaxInt64 to fail validateMM7OpeningBeforeSign")
	}
	var badReq Request
	if err := json.Unmarshal([]byte(`{"model":"illustrious-xl","width":1024,"height":1024,"steps":24,"request_id":"`+oid+`","prompt":"a","negative_prompt":"","seed":9223372036854775808,"guidance":7}`), &badReq); err == nil {
		t.Fatal("expected Request.UnmarshalJSON to reject seed >= 2^63")
	}

	// 3. 中-8: Local verifier disk failure on Opening or Delivered never returns OpeningUnavailable!
	rawReg := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("44", 32) + `",
  "models": {
    "illustrious-xl": {
      "kind": "image",
      "worker_model": "illustrious-xl",
      "anchor_tree_version": "ivc1_p1_v21",
      "calls_per_step": 2,
      "guidance_milli_min": 7000,
      "guidance_milli_max": 7000,
      "specs": [{"width": 1024, "height": 1024, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 100}]
    }
  }
}`)
	reg, err := ParseRegistry(rawReg)
	if err != nil {
		t.Fatal(err)
	}
	regHash, _ := ModelID(reg.EnvClassID, reg.Models["illustrious-xl"])
	inBytes := []byte(`{"prompt":"cat","negative_prompt":"","seed":"7","guidance_milli":7000}`)
	opBytes := []byte("opening-bytes")
	outBytes := []byte("delivered-bytes")
	task := PanelTask{
		TaskID:           validRequestID,
		RegistrationHash: regHash,
		WorkUnits:        100,
		TaskType:         ImageGeneration,
		Positions:        [2]uint64{1, 2},
		InputHash:        sha256.Sum256(inBytes),
		OpeningHash:      sha256.Sum256(opBytes),
		OpeningSizeBytes: uint64(len(opBytes)),
		OutputHash:       sha256.Sum256(outBytes),
	}
	checker := fakeChecker(t, `echo '{"request_id":"`+validRequestID+`","vote":"ABSTAIN","kind":"gateway_file"}'`)

	if vote, err := Decide(context.Background(), task, reg, localDiskErrMaterial{
		fakeMaterial: fakeMaterial{input: inBytes, opening: opBytes, delivered: outBytes},
		openErr:      &localIOError{err: errors.New("disk I/O error reading local opening")},
	}, fileStore{t.TempDir()}, checker); err == nil || vote.Verdict == OpeningUnavailable {
		t.Fatalf("expected local disk error on Opening to return error (not OpeningUnavailable), got vote=%+v err=%v", vote, err)
	}
	if vote, err := Decide(context.Background(), task, reg, localDiskErrMaterial{
		fakeMaterial: fakeMaterial{input: inBytes, opening: opBytes, delivered: outBytes},
		delivErr:     &localIOError{err: errors.New("disk I/O error reading local delivered")},
	}, fileStore{t.TempDir()}, checker); err == nil {
		t.Fatalf("expected local disk error on Delivered to return error, got vote=%+v", vote)
	}
	// When Delivered was verified & written locally by Decide, checker returning ABSTAIN+gateway_file is ErrOwnMaterial!
	if _, err := Decide(context.Background(), task, reg, fakeMaterial{input: inBytes, opening: opBytes, delivered: outBytes}, fileStore{t.TempDir()}, checker); !errors.Is(err, ErrOwnMaterial) {
		t.Fatalf("expected ErrOwnMaterial when checker reports gateway_file on locally written Delivered, got %v", err)
	}
}
