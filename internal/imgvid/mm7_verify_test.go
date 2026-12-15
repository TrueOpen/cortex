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

// Test-only MM7 commitment verification helpers (per R3-1.3: production verification
// executes exclusively in the Python ivc_audio.mm7_verifier_service behind
// ivc_audio.mm7_v1_cli; Go VerifyMM7Task is test-only and driven against the same
// REWORK3 contract & golden vectors).
const (
	MM7SingleStageLeafLayout  = "mm7-single-stage-v2"
	MM7TwoStageFaceLeafLayout = "mm7-two-stage-face-v2"
	MM7AudioF5LeafLayout      = "mm7-audio-f5-v2"
)

type MM7DenoiserStep struct {
	StepIdx        uint64 `json:"step_idx"`
	CallIdx        uint64 `json:"call_idx"`
	BatchSize      int    `json:"batch_size"`
	Shape          []int  `json:"shape"`
	DType          string `json:"dtype"`
	SHA256         string `json:"sha256"`
	TypedLeafSHA   string `json:"typed_leaf_sha256"`
	TensorZ64      string `json:"tensor_z64"`
	Stage          string `json:"stage"`
}

func (s MM7DenoiserStep) index(pos int) uint64 {
	if s.StepIdx != 0 || s.CallIdx == 0 {
		if s.StepIdx == 0 && s.CallIdx != 0 {
			return s.CallIdx
		}
		if s.StepIdx != 0 {
			return s.StepIdx
		}
	}
	return uint64(pos)
}

type MM7RefinedFace struct {
	FaceIdx       int               `json:"face_idx"`
	FaceOrderIdx  int               `json:"face_order_idx"`
	CropPNGSHA256 string            `json:"crop_png_sha256"`
	CropPNGZ64    string            `json:"crop_png_z64"`
	Steps         []MM7DenoiserStep `json:"steps"`
}

type MM7PerImageCommitment struct {
	ImageIdx              int               `json:"image_idx"`
	LeafLayout            string            `json:"leaf_layout"`
	MainSteps             []MM7DenoiserStep `json:"main_steps"`
	BasePNGSHA256         string            `json:"base_png_sha256"`
	Faces                 []MM7RefinedFace  `json:"faces"`
	OutputPNGSHA256       string            `json:"output_png_sha256"`
	TypedLeafKinds        []string          `json:"typed_leaf_kinds"`
	TypedLeafHashesSHA256 []string          `json:"typed_leaf_hashes_sha256"`
	SubtreeMerkleRoot     string            `json:"subtree_merkle_root"`
}

type MM7RequestParams struct {
	Mode               string `json:"mode"`
	N                  int    `json:"n"`
	Width              uint64 `json:"width"`
	Height             uint64 `json:"height"`
	ReqSteps           uint64 `json:"req_steps"`
	EffectiveSteps     uint64 `json:"effective_steps"`
	FaceDetailer       bool   `json:"face_detailer"`
	FaceEffectiveSteps uint64 `json:"face_effective_steps"`
}

type MM7ImageMeta struct {
	RequestParams   MM7RequestParams        `json:"request_params"`
	Images          []MM7PerImageCommitment `json:"images"`
	OutputPNGSHA256 []string                `json:"output_png_sha256"`
	MerkleRoot      string                  `json:"merkle_root"`
}

// MM7CommittedLora represents one committed LoRA entry inside opening["loras"].
// Per R3-4 F1, equality compares strictly (sha256, scale_milli) in order; any
// extra lora_id field is ignored.
type MM7CommittedLora struct {
	SHA256     string `json:"sha256"`
	ScaleMilli int64  `json:"scale_milli"`
}

type MM7Opening struct {
	Schema                string             `json:"schema"`
	HookVersion           string             `json:"hook_version"`
	OrderID               string             `json:"order_id"`
	ModelID               string             `json:"model_id"`
	Seed                  uint64             `json:"seed"`
	HardwareClass         map[string]any     `json:"hardware_class"`
	Loras                 []MM7CommittedLora `json:"loras"`
	SampleRate            uint64             `json:"sample_rate"`
	PCMSamples            uint64             `json:"pcm_samples"`
	PCMSHA256             string             `json:"pcm_sha256"`
	CommittedUnits        uint64             `json:"committed_units"`
	LeafLayout            string             `json:"leaf_layout"`
	TypedLeafKinds        []string           `json:"typed_leaf_kinds"`
	TypedLeafHashesSHA256 []string           `json:"typed_leaf_hashes_sha256"`
	MerkleRoot            string             `json:"merkle_root"`
	CreatedUnixMS         int64              `json:"created_unix_ms"`
	Clauses               []map[string]any   `json:"clauses"`
	Meta                  json.RawMessage    `json:"meta"`
	ImageMeta             MM7ImageMeta       `json:"-"`
}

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

type MM7StepRecomputer func(ctx context.Context, entry Entry, task VerifyTask, opening MM7Opening, delivered []byte) (replay map[string]bool, speechPass bool, reason string, err error)

func mm7TypedLeafV2Hash(kind string, payload []byte) ([32]byte, error) {
	switch kind {
	case "main_den", "base_png", "face_crop_png", "face_den", "final_png",
		"piper_logw", "piper_clause_pcm", "fish_raw_tokens", "f5_vel_step", "cosy2_sampled_steps", "final_wav":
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

func mm7EqualOrderLoras(orderLoras []LoraRef, committed []MM7CommittedLora) error {
	if len(committed) != len(orderLoras) {
		return fmt.Errorf("committed loras count %d != order loras count %d", len(committed), len(orderLoras))
	}
	for i := range orderLoras {
		wantSHA := strings.ToLower(strings.TrimSpace(orderLoras[i].SHA256))
		gotSHA := strings.ToLower(strings.TrimSpace(committed[i].SHA256))
		if gotSHA != wantSHA || committed[i].ScaleMilli != orderLoras[i].ScaleMilli {
			return fmt.Errorf("committed loras[%d] (%s, %d) != order loras[%d] (%s, %d)",
				i, gotSHA, committed[i].ScaleMilli, i, wantSHA, orderLoras[i].ScaleMilli)
		}
	}
	return nil
}

// VerifyMM7Task is the test-only structural, v2 Merkle, LoRA-binding, and
// TRUEOPEN_V1_FACE_STEP_SAMPLE_V1 reference checker driven in Go unit tests.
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

	// Note: per R2 A4 / R3-1.7, hardware_class mismatch in the miner's opening is NEVER
	// judged as HARD_REJECT against the miner.

	var inputSHAOpt [][32]byte
	if strings.TrimSpace(task.InputFile) != "" {
		inRaw, iErr := os.ReadFile(task.InputFile)
		if iErr != nil {
			return abstainRes("opening_unavailable", "read input file: "+iErr.Error()), nil
		}
		inSum := sha256.Sum256(inRaw)
		if task.InputSHA != "" && hex.EncodeToString(inSum[:]) != strings.ToLower(task.InputSHA) {
			return abstainRes("opening_unavailable", "input file hash mismatch"), nil
		}
		inputSHAOpt = append(inputSHAOpt, inSum)
	} else if strings.TrimSpace(task.InputSHA) != "" {
		inSum, hErr := hash32(strings.ToLower(strings.TrimSpace(task.InputSHA)))
		if hErr != nil {
			return reject("opening", "invalid task input_sha hex", nil), nil
		}
		inputSHAOpt = append(inputSHAOpt, inSum)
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
		if err := VerifyMM7AnchorRoot(entry, task.Request, delivered, openingRaw, wantRoot, inputSHAOpt...); err != nil {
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
		if opening.CommittedUnits == 0 {
			return reject("opening", "avo missing positive committed_units", nil), nil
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
		// Universal typed v2 audio Merkle check (R2 A3) & M18 philox_c0 requirement (R2 A1).
		if len(opening.TypedLeafKinds) == 0 || len(opening.TypedLeafKinds) != len(opening.TypedLeafHashesSHA256) {
			return reject("opening", "avo typed v2 leaf table missing or malformed", nil), nil
		}
		digests := make([][32]byte, 0, len(opening.TypedLeafHashesSHA256))
		for _, hStr := range opening.TypedLeafHashesSHA256 {
			d, hErr := hash32(strings.ToLower(hStr))
			if hErr != nil {
				return reject("opening", "avo typed_leaf_hashes_sha256 invalid hex", nil), nil
			}
			digests = append(digests, d)
		}
		if opening.TypedLeafKinds[len(opening.TypedLeafKinds)-1] != "final_wav" {
			return reject("opening", "avo last typed leaf must be final_wav", nil), nil
		}
		wantFinalWAV, lErr := mm7TypedLeafV2Hash("final_wav", delivered)
		if lErr != nil || digests[len(digests)-1] != wantFinalWAV {
			return reject("file", "avo final_wav typed leaf does not match delivered WAV", nil), nil
		}
		if gotMerkle := mm7MerkleRootFromLeafDigests(digests); gotMerkle != strings.ToLower(opening.MerkleRoot) {
			return reject("opening", fmt.Sprintf("avo typed v2 merkle_root %q != recomputed %q", opening.MerkleRoot, gotMerkle), nil), nil
		}
		if opening.LeafLayout == MM7AudioF5LeafLayout {
			for idx, cl := range opening.Clauses {
				rawPhilox, exists := cl["philox_c0"]
				if !exists || rawPhilox == nil {
					return reject("opening", fmt.Sprintf("f5 clause[%d] missing required philox_c0", idx), nil), nil
				}
				switch v := rawPhilox.(type) {
				case json.Number:
					if _, pErr := v.Int64(); pErr != nil {
						return reject("opening", fmt.Sprintf("f5 clause[%d] philox_c0 is not integer", idx), nil), nil
					}
				case float64:
					if float64(int64(v)) != v {
						return reject("opening", fmt.Sprintf("f5 clause[%d] philox_c0 is not integer", idx), nil), nil
					}
				default:
					return reject("opening", fmt.Sprintf("f5 clause[%d] philox_c0 invalid type", idx), nil), nil
				}
			}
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
	// R3-4 F1 & D-10: strict order_loras vs opening.Loras equality on (sha256, scale_milli).
	wantOrderLoras := task.Request.Loras
	if task.OrderLoras != nil {
		wantOrderLoras = task.OrderLoras
	}
	if err := mm7EqualOrderLoras(wantOrderLoras, opening.Loras); err != nil {
		return reject("opening", err.Error(), nil), nil
	}

	wantN := 1
	if task.Request.N > 1 {
		wantN = int(task.Request.N)
	} else if entry.N > 1 {
		wantN = entry.N
	}
	if len(delivered) == 0 {
		return abstainRes(ReasonGatewayFile, "delivered image payload unavailable"), nil
	}
	pngs, uErr := UnpackMM7MultiPNG(delivered, wantN)
	if uErr != nil {
		return reject("file", uErr.Error(), nil), nil
	}
	if len(opening.ImageMeta.OutputPNGSHA256) != wantN {
		return reject("opening", fmt.Sprintf("ivo meta.output_png_sha256 len=%d != expected n=%d", len(opening.ImageMeta.OutputPNGSHA256), wantN), nil), nil
	}
	for i, png := range pngs {
		sum := sha256.Sum256(png)
		if !isLowerHex(opening.ImageMeta.OutputPNGSHA256[i]) || len(opening.ImageMeta.OutputPNGSHA256[i]) != 64 {
			return reject("opening", fmt.Sprintf("ivo meta.output_png_sha256[%d] invalid hex", i), nil), nil
		}
		if hex.EncodeToString(sum[:]) != opening.ImageMeta.OutputPNGSHA256[i] {
			return reject("file", fmt.Sprintf("delivered image[%d] sha256 != ivo output_png_sha256[%d]", i, i), nil), nil
		}
	}

	// R2 A3: universal per-image typed v2 Merkle subtrees across n >= 1 images.
	if len(opening.ImageMeta.Images) != wantN {
		return reject("opening", fmt.Sprintf("ivo meta.images len=%d != expected n=%d", len(opening.ImageMeta.Images), wantN), nil), nil
	}
	var taskID32 [32]byte
	if rawID, dErr := hex.DecodeString(reqID); dErr == nil && len(rawID) == 32 {
		copy(taskID32[:], rawID)
	}
	hasPositions := len(task.Positions) == 2
	var rawPos [2]uint64
	if hasPositions {
		rawPos = [2]uint64{task.Positions[0], task.Positions[1]}
	}

	subtreeDigests := make([][32]byte, 0, wantN)
	for i, img := range opening.ImageMeta.Images {
		if img.ImageIdx != i {
			return reject("opening", fmt.Sprintf("ivo meta.images[%d].image_idx=%d", i, img.ImageIdx), nil), nil
		}
		if img.LeafLayout != MM7SingleStageLeafLayout && img.LeafLayout != MM7TwoStageFaceLeafLayout {
			return reject("opening", fmt.Sprintf("ivo meta.images[%d] unsupported leaf_layout %q", i, img.LeafLayout), nil), nil
		}
		if strings.ToLower(img.OutputPNGSHA256) != opening.ImageMeta.OutputPNGSHA256[i] {
			return reject("opening", fmt.Sprintf("ivo meta.images[%d].output_png_sha256 mismatch", i), nil), nil
		}
		if len(img.TypedLeafKinds) == 0 || len(img.TypedLeafKinds) != len(img.TypedLeafHashesSHA256) {
			return reject("opening", fmt.Sprintf("ivo meta.images[%d] typed leaf table malformed", i), nil), nil
		}
		leafDigests := make([][32]byte, 0, len(img.TypedLeafHashesSHA256))
		for _, hStr := range img.TypedLeafHashesSHA256 {
			d, hErr := hash32(strings.ToLower(hStr))
			if hErr != nil {
				return reject("opening", fmt.Sprintf("ivo meta.images[%d] typed leaf hash invalid hex", i), nil), nil
			}
			leafDigests = append(leafDigests, d)
		}
		if img.TypedLeafKinds[len(img.TypedLeafKinds)-1] != "final_png" {
			return reject("opening", fmt.Sprintf("ivo meta.images[%d] last typed leaf must be final_png", i), nil), nil
		}
		wantFinal, lErr := mm7TypedLeafV2Hash("final_png", pngs[i])
		if lErr != nil || leafDigests[len(leafDigests)-1] != wantFinal {
			return reject("file", fmt.Sprintf("ivo meta.images[%d] final_png leaf mismatch", i), nil), nil
		}
		gotSubtree := mm7MerkleRootFromLeafDigests(leafDigests)
		if gotSubtree != strings.ToLower(img.SubtreeMerkleRoot) {
			return reject("opening", fmt.Sprintf("ivo meta.images[%d] subtree_merkle_root %q != %q", i, img.SubtreeMerkleRoot, gotSubtree), nil), nil
		}
		subBytes, sErr := hash32(gotSubtree)
		if sErr != nil {
			return reject("opening", "invalid subtree merkle root", nil), nil
		}
		subtreeDigests = append(subtreeDigests, subBytes)

		byMainStep := make(map[uint64]MM7DenoiserStep, len(img.MainSteps))
		for pos, st := range img.MainSteps {
			if !isLowerHex(st.SHA256) || len(st.SHA256) != 64 {
				return reject("opening", fmt.Sprintf("ivo meta.images[%d] main_step sha256 malformed", i), nil), nil
			}
			byMainStep[st.index(pos)] = st
		}
		for _, sampled := range task.Steps {
			if _, ok := byMainStep[sampled]; !ok {
				return reject("opening", fmt.Sprintf("sampled step %d missing from ivo meta.images[%d].main_steps", sampled, i), nil), nil
			}
		}

		// R3-3: check refined face steps sampled under TRUEOPEN_V1_FACE_STEP_SAMPLE_V1.
		if img.LeafLayout == MM7TwoStageFaceLeafLayout && len(img.Faces) > 0 && hasPositions {
			faceStepsTotal := opening.ImageMeta.RequestParams.FaceEffectiveSteps
			for fIdx, face := range img.Faces {
				if faceStepsTotal == 0 {
					faceStepsTotal = uint64(len(face.Steps))
				}
				if faceStepsTotal == 0 {
					return reject("opening", fmt.Sprintf("ivo meta.images[%d].faces[%d] has 0 steps", i, fIdx), nil), nil
				}
				sampledFaceSteps, fErr := SampleFaceSteps(rawPos, taskID32, uint32(i), uint32(fIdx), faceStepsTotal)
				if fErr != nil {
					return reject("opening", fErr.Error(), nil), nil
				}
				byFaceStep := make(map[uint64]MM7DenoiserStep, len(face.Steps))
				for pos, fst := range face.Steps {
					if !isLowerHex(fst.SHA256) || len(fst.SHA256) != 64 {
						return reject("opening", fmt.Sprintf("ivo meta.images[%d].faces[%d] step sha256 malformed", i, fIdx), nil), nil
					}
					byFaceStep[fst.index(pos)] = fst
				}
				for _, fs := range sampledFaceSteps {
					if _, ok := byFaceStep[fs]; !ok {
						return reject("opening", fmt.Sprintf("sampled face step %d missing from ivo meta.images[%d].faces[%d]", fs, i, fIdx), nil), nil
					}
				}
			}
		}
	}
	if gotTopMerkle := mm7MerkleRootFromLeafDigests(subtreeDigests); gotTopMerkle != strings.ToLower(opening.ImageMeta.MerkleRoot) {
		return reject("opening", fmt.Sprintf("ivo meta.merkle_root %q != recomputed %q", opening.ImageMeta.MerkleRoot, gotTopMerkle), nil), nil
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

func NewMM7Checker(registry Registry, workDir string, recompute MM7StepRecomputer) *Checker {
	return &Checker{
		Program:     "mm7-checker-test",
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
