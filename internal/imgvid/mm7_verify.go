package imgvid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// MM7 staged commitment schemas produced by llm-multimodal-worker
// (common/ivc_loopback.py IvcOrderContext.to_commitment_dict).
const (
	MM7SchemaIVOv1             = "trueopen.mm7.ivo.v1"
	MM7SchemaAVOv1             = "trueopen.mm7.avo.v1"
	MM7TwoStageFaceLeafLayout  = "mm7-two-stage-face-v2"
	VoiceRefDirEnv             = "TRUEOPEN_VOICE_REF_DIR"
)

// MM7DenoiserStep is one recorded denoiser forward call inside meta.steps of trueopen.mm7.ivo.v1.
type MM7DenoiserStep struct {
	CallIdx   uint64 `json:"call_idx"`
	BatchSize int    `json:"batch_size"`
	Shape     []int  `json:"shape"`
	DType     string `json:"dtype"`
	SHA256    string `json:"sha256"`
	Stage     string `json:"stage"`
}

// MM7ImageMeta holds the image commitment metadata inside meta of trueopen.mm7.ivo.v1.
type MM7ImageMeta struct {
	DenoiserCalls         int                `json:"denoiser_calls"`
	Steps                 []MM7DenoiserStep  `json:"steps"`
	FaceBoxes             []map[string]any   `json:"face_boxes"`
	FaceCropPNGSHA256List []string           `json:"face_crop_png_sha256_list"`
	BasePNGSHA256List     []string           `json:"base_png_sha256_list"`
	OutputPNGSHA256       []string           `json:"output_png_sha256"`
	LeafLayout            string             `json:"leaf_layout"`
	TypedLeafKinds        []string           `json:"typed_leaf_kinds"`
	TypedLeafHashesSHA256 []string           `json:"typed_leaf_hashes_sha256"`
	MerkleRoot            string             `json:"merkle_root"`
}

// MM7Opening is the parsed anchor-opening.ivo JSON payload produced by llm-multimodal-worker.
type MM7Opening struct {
	Schema        string           `json:"schema"`
	OrderID       string           `json:"order_id"`
	ModelID       string           `json:"model_id"`
	Seed          uint64           `json:"seed"`
	HardwareClass map[string]any   `json:"hardware_class"`
	SampleRate    uint64           `json:"sample_rate"`
	PCMSamples    uint64           `json:"pcm_samples"`
	PCMSHA256     string           `json:"pcm_sha256"`
	CreatedUnixMS int64            `json:"created_unix_ms"`
	Clauses       []map[string]any `json:"clauses"`
	Meta          json.RawMessage  `json:"meta"`
	ImageMeta     MM7ImageMeta     `json:"-"`
}

// ParseMM7Opening decodes and validates the base envelope of an MM7 .ivo.json / .avo.json opening.
func ParseMM7Opening(raw []byte) (MM7Opening, error) {
	var opening MM7Opening
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&opening); err != nil {
		return MM7Opening{}, fmt.Errorf("decode mm7 opening JSON: %w", err)
	}
	if opening.Schema != MM7SchemaIVOv1 && opening.Schema != MM7SchemaAVOv1 {
		return MM7Opening{}, fmt.Errorf("unsupported mm7 opening schema %q", opening.Schema)
	}
	if opening.OrderID == "" {
		return MM7Opening{}, errors.New("mm7 opening carries empty order_id")
	}
	if opening.Schema == MM7SchemaIVOv1 && len(bytes.TrimSpace(opening.Meta)) > 0 && !bytes.Equal(bytes.TrimSpace(opening.Meta), []byte("null")) {
		if err := json.Unmarshal(opening.Meta, &opening.ImageMeta); err != nil {
			return MM7Opening{}, fmt.Errorf("decode mm7 image meta: %w", err)
		}
	}
	return opening, nil
}

// MM7StepRecomputer optionally replays sampled denoiser steps or speech clauses on GPU/CPU
// after structural & Merkle commitment checks succeed. Returning replay[step]=false rejects
// that sampled step (mapped to StepSlotReject = 1_000_000 by Package C StepSlots); returning
// ok=false for speech rejects the speech task.
type MM7StepRecomputer func(ctx context.Context, entry Entry, task VerifyTask, opening MM7Opening, delivered []byte) (replay map[string]bool, speechPass bool, reason string, err error)

func mm7TypedLeafV2Hash(kind string, payload []byte) ([32]byte, error) {
	switch kind {
	case "main_den", "base_png", "face_crop_png", "face_den", "final_png":
	default:
		return [32]byte{}, fmt.Errorf("unsupported mm7 v2 leaf kind %q", kind)
	}
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write([]byte("mm7:leaf:v2:" + kind + "\x00"))
	h.Write(payload)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, nil
}

func mm7MerkleRootFromLeafDigests(digests [][32]byte) string {
	if len(digests) == 0 {
		empty := sha256.Sum256([]byte("MM7-EMPTY"))
		return hex.EncodeToString(empty[:])
	}
	layer := append([][32]byte(nil), digests...)
	for len(layer) > 1 {
		nxt := make([][32]byte, 0, (len(layer)+1)/2)
		for i := 0; i < len(layer); i += 2 {
			left := layer[i]
			right := left
			if i+1 < len(layer) {
				right = layer[i+1]
			}
			nxt = append(nxt, nodeHash(left, right))
		}
		layer = nxt
	}
	return hex.EncodeToString(layer[0][:])
}

// VerifyMM7Task verifies an unpacked Package C VerifyTask (input, output.bin,
// anchor-opening.ivo) against the MM7 commitment rules and optional step/clause replay.
func VerifyMM7Task(ctx context.Context, registry Registry, model string, task VerifyTask, recompute MM7StepRecomputer) (VerifyResult, error) {
	reqID := task.Request.RequestID
	reject := func(kind, reason string, replay map[string]bool) VerifyResult {
		return VerifyResult{
			Label:     task.Label,
			RequestID: reqID,
			Vote:      "FAIL",
			Kind:      kind,
			Reason:    reason,
			Sampled:   task.Steps,
			Replay:    replay,
		}
	}
	abstainRes := func(kind, reason string) VerifyResult {
		return VerifyResult{
			Label:     task.Label,
			RequestID: reqID,
			Vote:      "ABSTAIN",
			Kind:      kind,
			Reason:    reason,
		}
	}

	entry, err := registry.Entry(model)
	if err != nil {
		return abstainRes(ReasonRequestInvalid, err.Error()), nil
	}
	if strings.TrimSpace(task.Opening) == "" {
		return abstainRes("opening_unavailable", "missing opening path"), nil
	}
	openingRaw, err := os.ReadFile(task.Opening)
	if err != nil {
		return abstainRes("opening_unavailable", err.Error()), nil
	}
	openingSum := sha256.Sum256(openingRaw)
	if task.OpeningSHA != "" && hex.EncodeToString(openingSum[:]) != strings.ToLower(task.OpeningSHA) {
		return abstainRes("opening_unavailable", "opening file hash mismatch"), nil
	}
	wantRoot, err := hash32(strings.ToLower(task.Root))
	if err != nil {
		return reject("opening", "invalid task root hex", nil), nil
	}

	if len(task.Request.Loras) > 0 {
		if entry.OrderInput == nil || entry.OrderInput.Lora == nil {
			return abstainRes(ReasonRequestInvalid, "entry registers no lora block"), nil
		}
		if strings.TrimSpace(task.LoraDir) == "" {
			return abstainRes("opening_unavailable", "missing lora_dir"), nil
		}
		for _, l := range task.Request.Loras {
			p := filepath.Join(task.LoraDir, LoraFileName(l.SHA256))
			if !LoraFileMatches(p, l.SHA256, entry.OrderInput.Lora.File.MaxBytes) {
				return abstainRes("opening_unavailable", "missing or mismatched LoRA "+l.SHA256), nil
			}
		}
	}

	opening, err := ParseMM7Opening(openingRaw)
	if err != nil {
		return reject("opening", err.Error(), nil), nil
	}
	if opening.OrderID != reqID {
		return reject("opening", fmt.Sprintf("opening order_id %q != request_id %q", opening.OrderID, reqID), nil), nil
	}
	if opening.Seed != task.Request.Seed {
		return reject("opening", fmt.Sprintf("opening seed %d != request seed %d", opening.Seed, task.Request.Seed), nil), nil
	}
	expectedWorkerModel := strings.TrimSpace(entry.WorkerModel)
	if expectedWorkerModel == "" {
		expectedWorkerModel = model
	}
	if opening.ModelID != expectedWorkerModel && opening.ModelID != model {
		return reject("opening", fmt.Sprintf("opening model_id %q != expected %q", opening.ModelID, expectedWorkerModel), nil), nil
	}

	var delivered []byte
	if strings.TrimSpace(task.Delivered) != "" {
		delivered, err = os.ReadFile(task.Delivered)
		if err != nil {
			return abstainRes("opening_unavailable", "read delivered file: "+err.Error()), nil
		}
		delivSum := sha256.Sum256(delivered)
		if task.ReceiptFileSHA != "" && hex.EncodeToString(delivSum[:]) != strings.ToLower(task.ReceiptFileSHA) {
			return reject("file", "delivered file hash does not match receipt_file_sha", nil), nil
		}
		if err := VerifyMM7AnchorRoot(entry, task.Request, delivered, openingRaw, wantRoot); err != nil {
			return reject("opening", err.Error(), nil), nil
		}
	}

	if entry.IsSpeech() {
		if opening.Schema != MM7SchemaAVOv1 {
			return reject("opening", fmt.Sprintf("speech task requires %s, got %q", MM7SchemaAVOv1, opening.Schema), nil), nil
		}
		if opening.SampleRate != entry.Speech.SampleRate {
			return reject("opening", fmt.Sprintf("avo sample_rate %d != registered %d", opening.SampleRate, entry.Speech.SampleRate), nil), nil
		}
		if !isLowerHex(opening.PCMSHA256) || len(opening.PCMSHA256) != 64 {
			return reject("opening", "avo pcm_sha256 is not 64 lowercase hex", nil), nil
		}
		if len(delivered) == 0 {
			return abstainRes(ReasonGatewayFile, "delivered WAV unavailable"), nil
		}
		frames, wErr := CanonicalWAVFrames(delivered, entry.Speech.Channels, entry.Speech.SampleRate)
		if wErr != nil {
			return reject("file", "delivered file is not canonical WAV: "+wErr.Error(), nil), nil
		}
		if err := entry.CheckSpeechSampleCount(task.Request, frames); err != nil {
			return reject("file", err.Error(), nil), nil
		}
		if wantSamples := frames * entry.Speech.Channels; opening.PCMSamples != wantSamples {
			return reject("file", fmt.Sprintf("avo pcm_samples %d != WAV samples %d", opening.PCMSamples, wantSamples), nil), nil
		}
		pcmSum := sha256.Sum256(delivered[wavHeaderSize:])
		if hex.EncodeToString(pcmSum[:]) != opening.PCMSHA256 {
			return reject("file", "WAV PCM16 payload does not hash to avo pcm_sha256", nil), nil
		}
		if recompute != nil {
			_, pass, reason, rErr := recompute(ctx, entry, task, opening, delivered)
			if rErr != nil {
				return VerifyResult{}, rErr
			}
			if !pass {
				return reject("audio", reason, nil), nil
			}
		}
		return VerifyResult{
			Label:     task.Label,
			RequestID: reqID,
			Vote:      "PASS",
		}, nil
	}

	// Image verification (trueopen.mm7.ivo.v1).
	if opening.Schema != MM7SchemaIVOv1 {
		return reject("opening", fmt.Sprintf("image task requires %s, got %q", MM7SchemaIVOv1, opening.Schema), nil), nil
	}
	if len(opening.ImageMeta.OutputPNGSHA256) != 1 || !isLowerHex(opening.ImageMeta.OutputPNGSHA256[0]) || len(opening.ImageMeta.OutputPNGSHA256[0]) != 64 {
		return reject("opening", "ivo meta.output_png_sha256 must contain exactly 1 64-hex digest", nil), nil
	}
	if task.ReceiptFileSHA != "" && opening.ImageMeta.OutputPNGSHA256[0] != strings.ToLower(task.ReceiptFileSHA) {
		return reject("file", "ivo output_png_sha256 does not match receipt_file_sha", nil), nil
	}
	if opening.ImageMeta.LeafLayout == MM7TwoStageFaceLeafLayout {
		kinds := opening.ImageMeta.TypedLeafKinds
		hashes := opening.ImageMeta.TypedLeafHashesSHA256
		if len(kinds) == 0 || len(kinds) != len(hashes) {
			return reject("opening", "ivo two-stage face leaf table malformed", nil), nil
		}
		digests := make([][32]byte, 0, len(hashes))
		for _, hStr := range hashes {
			d, hErr := hash32(hStr)
			if hErr != nil {
				return reject("opening", "ivo typed_leaf_hashes_sha256 invalid hex", nil), nil
			}
			digests = append(digests, d)
		}
		if len(delivered) > 0 && kinds[len(kinds)-1] == "final_png" {
			wantFinal, lErr := mm7TypedLeafV2Hash("final_png", delivered)
			if lErr != nil || digests[len(digests)-1] != wantFinal {
				return reject("file", "ivo final_png typed leaf does not match delivered PNG", nil), nil
			}
		}
		if gotMerkle := mm7MerkleRootFromLeafDigests(digests); gotMerkle != strings.ToLower(opening.ImageMeta.MerkleRoot) {
			return reject("opening", fmt.Sprintf("ivo typed v2 merkle_root %q != recomputed %q", opening.ImageMeta.MerkleRoot, gotMerkle), nil), nil
		}
	}
	if opening.ImageMeta.DenoiserCalls != len(opening.ImageMeta.Steps) {
		return reject("opening", "ivo denoiser_calls does not match len(meta.steps)", nil), nil
	}
	if len(opening.ImageMeta.Steps) > 0 {
		byStep := make(map[uint64]MM7DenoiserStep, len(opening.ImageMeta.Steps))
		for _, st := range opening.ImageMeta.Steps {
			if !isLowerHex(st.SHA256) || len(st.SHA256) != 64 {
				return reject("opening", "ivo step sha256 malformed", nil), nil
			}
			byStep[st.CallIdx] = st
		}
		for _, sampled := range task.Steps {
			if _, ok := byStep[sampled]; !ok {
				return reject("opening", fmt.Sprintf("sampled step %d missing from ivo meta.steps", sampled), nil), nil
			}
		}
	}
	if len(delivered) == 0 {
		return abstainRes(ReasonGatewayFile, "delivered PNG unavailable"), nil
	}

	replay := make(map[string]bool, len(task.Steps))
	for _, s := range task.Steps {
		replay[decimal(s)] = true
	}
	if recompute != nil {
		gotReplay, _, reason, rErr := recompute(ctx, entry, task, opening, delivered)
		if rErr != nil {
			return VerifyResult{}, rErr
		}
		if len(gotReplay) > 0 {
			replay = gotReplay
		}
		for _, s := range task.Steps {
			if matched, ok := replay[decimal(s)]; ok && !matched {
				return reject(replayKind, reason, replay), nil
			}
		}
	}
	return VerifyResult{
		Label:     task.Label,
		RequestID: reqID,
		Vote:      "PASS",
		Sampled:   task.Steps,
		Replay:    replay,
	}, nil
}

// NewMM7Checker constructs an *imgvid.Checker compatible with imgvid.Decide and
// Package C v1verify.StepComputer that executes VerifyMM7Task over the standard
// `verify --reg ... --model ... --tasks ... --out ...` CLI contract.
func NewMM7Checker(registry Registry, workDir string, recompute MM7StepRecomputer) *Checker {
	return &Checker{
		Program:     "mm7-checker",
		RegistryDir: workDir,
		WorkDir:     workDir,
		Run: func(ctx context.Context, _ string, args []string) ([]byte, int, error) {
			if len(args) == 0 || args[0] != "verify" {
				return nil, 3, fmt.Errorf("unsupported mm7-checker subcommand %v", args)
			}
			var model, tasksPath, outPath string
			for i := 1; i+1 < len(args); i += 2 {
				switch args[i] {
				case "--model":
					model = args[i+1]
				case "--tasks":
					tasksPath = args[i+1]
				case "--out":
					outPath = args[i+1]
				}
			}
			if model == "" || tasksPath == "" {
				return nil, 3, errors.New("mm7-checker verify requires --model and --tasks")
			}
			var tasks []VerifyTask
			if err := readJSON(tasksPath, &tasks); err != nil || len(tasks) != 1 {
				return nil, 3, fmt.Errorf("read tasks %q: %w", tasksPath, err)
			}
			res, err := VerifyMM7Task(ctx, registry, model, tasks[0], recompute)
			if err != nil {
				return nil, -1, err
			}
			line, err := json.Marshal(res)
			if err != nil {
				return nil, -1, err
			}
			if outPath != "" {
				rows, _ := json.Marshal([]VerifyResult{res})
				_ = os.WriteFile(outPath, rows, 0o600)
			}
			code := 0
			if res.Vote == "FAIL" {
				code = 1
			}
			return append(line, '\n'), code, nil
		},
	}
}
