package v1verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/imgvid"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type mm7GoldenVectorDoc struct {
	Schema            string                       `json:"schema"`
	StepPositionsDom  string                       `json:"step_positions_domain"`
	FaceStepSampleDom string                       `json:"face_step_sample_domain"`
	PanelVoteCases    []mm7PanelVoteGoldenVector   `json:"panel_vote_cases"`
	SpeechVoteCases   []mm7SpeechVoteGoldenVector  `json:"speech_panel_vote_cases"`
	AnchorTreeCases   []mm7AnchorTreeGoldenVector  `json:"mm7_anchor_tree_cases"`
	FaceSampleCases   []mm7FaceSampleGoldenVector  `json:"face_step_sample_cases"`
}

type mm7PositionVerdictJSON struct {
	Position string `json:"position"`
	Verdict  string `json:"verdict"`
}

type mm7PanelVoteGoldenVector struct {
	Name             string                   `json:"name"`
	Positions        [2]string                `json:"positions"`
	TotalSteps       uint64                   `json:"total_steps"`
	SampledSteps     [2]uint64                `json:"sampled_steps"`
	NumSlots         int                      `json:"num_slots"`
	CheckerVote      string                   `json:"checker_vote"`
	CheckerKind      string                   `json:"checker_kind"`
	Replay           map[string]bool          `json:"replay"`
	PanelVerdict     string                   `json:"panel_verdict"`
	AbstainReason    string                   `json:"abstain_reason,omitempty"`
	PositionVerdicts []mm7PositionVerdictJSON `json:"position_verdicts,omitempty"`
	StepSlots        []uint32                 `json:"step_slots,omitempty"`
	StepSlotsError   string                   `json:"step_slots_error,omitempty"`
}

type mm7SpeechVoteGoldenVector struct {
	Name             string                   `json:"name"`
	Positions        [2]string                `json:"positions"`
	NumSlots         int                      `json:"num_slots"`
	CheckerVote      string                   `json:"checker_vote"`
	CheckerKind      string                   `json:"checker_kind"`
	PanelVerdict     string                   `json:"panel_verdict"`
	AbstainReason    string                   `json:"abstain_reason,omitempty"`
	PositionVerdicts []mm7PositionVerdictJSON `json:"position_verdicts,omitempty"`
	StepSlots        []uint32                 `json:"step_slots,omitempty"`
	StepSlotsError   string                   `json:"step_slots_error,omitempty"`
}

type mm7AnchorTreeGoldenVector struct {
	Name              string   `json:"name"`
	Kind              string   `json:"kind"`
	RequestID         string   `json:"request_id"`
	Steps             uint64   `json:"steps,omitempty"`
	CallsPerStep      uint64   `json:"calls_per_step,omitempty"`
	SampleRate        uint64   `json:"sample_rate,omitempty"`
	Channels          uint64   `json:"channels,omitempty"`
	ChunkSamples      uint64   `json:"chunk_samples,omitempty"`
	DeliveredHex      string   `json:"delivered_hex"`
	DeliveredSHA256   string   `json:"delivered_sha256"`
	CommitmentSHA256  string   `json:"commitment_sha256"`
	InputSHA256       string   `json:"input_sha256,omitempty"`
	LeafCount         uint64   `json:"leaf_count"`
	OutputFilePathHex []string `json:"output_file_path_hex"`
	AnchorRootHex     string   `json:"anchor_root_hex"`
}

type mm7FaceSampleGoldenVector struct {
	Name               string   `json:"name"`
	StepSeedHex        string   `json:"step_seed_hex"`
	TaskIDHex          string   `json:"task_id_hex"`
	MainPositions      [2]string `json:"main_positions"`
	ImageIdx           uint32   `json:"image_idx"`
	FaceIdx            uint32   `json:"face_idx"`
	FaceEffectiveSteps uint64   `json:"face_effective_steps"`
	FaceRawPositions   [2]string `json:"face_raw_positions"`
	SampledFaceSteps   []uint64 `json:"sampled_face_steps"`
}

func classifyStepSlotsError(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrWorkerEvidenceInvalid) {
		return "worker_evidence_invalid"
	}
	return "unreported_no_slot_verdict"
}

func buildCanonicalGoldenWAV(sampleRate, channels uint64, samples []int16) []byte {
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

func buildMM7GoldenVectorDoc(t *testing.T) mm7GoldenVectorDoc {
	t.Helper()
	stepSeed := sha256.Sum256([]byte("trueopen-mm7-rework3-golden-step-seed"))
	taskIDA := sha256.Sum256([]byte("trueopen-mm7-rework3-golden-task-a"))
	posA, err := StepPositions(stepSeed[:], taskIDA)
	if err != nil {
		t.Fatal(err)
	}
	const totalSteps = uint64(24)
	sampledA, err := imgvid.SampleFromRaw(posA, totalSteps)
	if err != nil {
		t.Fatal(err)
	}
	s0Key := strconv.FormatUint(sampledA[0], 10)
	s1Key := strconv.FormatUint(sampledA[1], 10)

	type rawPanelSpec struct {
		name      string
		vote      string
		kind      string
		replay    map[string]bool
		numSlots  int
	}
	panelSpecs := []rawPanelSpec{
		{"image_pass_both_positions", "PASS", "", map[string]bool{s0Key: true, s1Key: true}, 2},
		{"image_fail_steps_first_position_only", "FAIL", "steps", map[string]bool{s0Key: false, s1Key: true}, 2},
		{"image_fail_steps_second_position_only", "FAIL", "steps", map[string]bool{s0Key: true, s1Key: false}, 2},
		{"image_fail_steps_both_positions", "FAIL", "steps", map[string]bool{s0Key: false, s1Key: false}, 2},
		{"image_fail_steps_second_unreached", "FAIL", "steps", map[string]bool{s0Key: true}, 2},
		{"image_fail_opening_overrides_replay", "FAIL", "opening", map[string]bool{s0Key: true, s1Key: true}, 2},
		{"image_fail_structure", "FAIL", "structure", map[string]bool{}, 2},
		{"image_fail_file", "FAIL", "file", map[string]bool{}, 2},
		{"image_abstain_opening_unavailable", "ABSTAIN", "opening_unavailable", nil, 2},
		{"image_abstain_request_not_registered", "ABSTAIN", "request_not_registered", nil, 2},
		{"image_abstain_gateway_file", "ABSTAIN", "gateway_file", nil, 2},
		{"image_verifier_fail", "VERIFIER_FAIL", "verifier", nil, 2},
	}

	var panelCases []mm7PanelVoteGoldenVector
	for _, sp := range panelSpecs {
		res := imgvid.VerifyResult{
			RequestID: hex.EncodeToString(taskIDA[:]),
			Vote:      sp.vote,
			Kind:      sp.kind,
			Sampled:   []uint64{sampledA[0], sampledA[1]},
			Replay:    sp.replay,
		}
		pv, pErr := imgvid.PanelVote(res, posA, totalSteps)
		if pErr != nil {
			t.Fatalf("%s PanelVote: %v", sp.name, pErr)
		}
		var posOut []mm7PositionVerdictJSON
		for _, item := range pv.Positions {
			posOut = append(posOut, mm7PositionVerdictJSON{
				Position: strconv.FormatUint(item.Position, 10),
				Verdict:  item.Verdict.String(),
			})
		}
		slots, sErr := StepSlots(pv, sp.numSlots)
		panelCases = append(panelCases, mm7PanelVoteGoldenVector{
			Name:             sp.name,
			Positions:        [2]string{strconv.FormatUint(posA[0], 10), strconv.FormatUint(posA[1], 10)},
			TotalSteps:       totalSteps,
			SampledSteps:     sampledA,
			NumSlots:         sp.numSlots,
			CheckerVote:      sp.vote,
			CheckerKind:      sp.kind,
			Replay:           sp.replay,
			PanelVerdict:     pv.Verdict.String(),
			AbstainReason:    pv.AbstainReason,
			PositionVerdicts: posOut,
			StepSlots:        slots,
			StepSlotsError:   classifyStepSlotsError(sErr),
		})
	}

	speechSpecs := []struct {
		name     string
		vote     string
		kind     string
		numSlots int
	}{
		{"speech_pass", "PASS", "", 2},
		{"speech_fail_audio", "FAIL", "audio", 2},
		{"speech_fail_codes", "FAIL", "codes", 2},
		{"speech_fail_opening", "FAIL", "opening", 2},
		{"speech_fail_structure", "FAIL", "structure", 2},
		{"speech_fail_file", "FAIL", "file", 2},
		{"speech_abstain_opening_unavailable", "ABSTAIN", "opening_unavailable", 2},
		{"speech_abstain_request_not_registered", "ABSTAIN", "request_not_registered", 2},
		{"speech_verifier_fail", "VERIFIER_FAIL", "verifier", 2},
	}
	var speechCases []mm7SpeechVoteGoldenVector
	for _, sp := range speechSpecs {
		res := imgvid.VerifyResult{
			RequestID: hex.EncodeToString(taskIDA[:]),
			Vote:      sp.vote,
			Kind:      sp.kind,
		}
		sv, vErr := imgvid.SpeechPanelVote(res, posA)
		if vErr != nil {
			t.Fatalf("%s SpeechPanelVote: %v", sp.name, vErr)
		}
		var posOut []mm7PositionVerdictJSON
		for _, item := range sv.Positions {
			posOut = append(posOut, mm7PositionVerdictJSON{
				Position: strconv.FormatUint(item.Position, 10),
				Verdict:  item.Verdict.String(),
			})
		}
		slots, sErr := StepSlots(sv, sp.numSlots)
		speechCases = append(speechCases, mm7SpeechVoteGoldenVector{
			Name:             sp.name,
			Positions:        [2]string{strconv.FormatUint(posA[0], 10), strconv.FormatUint(posA[1], 10)},
			NumSlots:         sp.numSlots,
			CheckerVote:      sp.vote,
			CheckerKind:      sp.kind,
			PanelVerdict:     sv.Verdict.String(),
			AbstainReason:    sv.AbstainReason,
			PositionVerdicts: posOut,
			StepSlots:        slots,
			StepSlotsError:   classifyStepSlotsError(sErr),
		})
	}

	// MM7AnchorTree golden vectors (n=1 PNG, n=2 multi_png JSON, speech WAV).
	reqIDHex := hex.EncodeToString(taskIDA[:])
	openingBytes := []byte(`{"schema":"trueopen.mm7.ivo.v1","hook_version":"mm7-ivo-v2"}` + "\n")
	commitSHA := sha256.Sum256(openingBytes)
	rawOrderInput := []byte(`{"prompt":"golden order input","seed":42,"guidance_milli":7000,"negative_prompt":null}`)
	inputSHA := sha256.Sum256(rawOrderInput)
	png0 := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("mm7-golden-png-0")...)
	png1 := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, []byte("mm7-golden-png-1")...)
	multiPNG, err := imgvid.PackMM7MultiPNG([][]byte{png0, png1})
	if err != nil {
		t.Fatal(err)
	}
	wavSamples := make([]int16, 250)
	for i := range wavSamples {
		wavSamples[i] = int16(i*17 - 1000)
	}
	wavBytes := buildCanonicalGoldenWAV(24000, 1, wavSamples)

	var anchorCases []mm7AnchorTreeGoldenVector
	addImageAnchor := func(name string, steps, calls uint64, file []byte) {
		entry := imgvid.Entry{Kind: "image", CallsPerStep: calls}
		req := imgvid.Request{Model: "flux-dev-fp8", RequestID: reqIDHex, Steps: steps, Width: 1024, Height: 1024}
		root, path, leaves, aErr := imgvid.MM7AnchorTree(entry, req, file, commitSHA, inputSHA)
		if aErr != nil {
			t.Fatal(aErr)
		}
		pathHex := make([]string, len(path))
		for i, p := range path {
			pathHex[i] = hex.EncodeToString(p[:])
		}
		fileSum := sha256.Sum256(file)
		anchorCases = append(anchorCases, mm7AnchorTreeGoldenVector{
			Name:              name,
			Kind:              "image",
			RequestID:         reqIDHex,
			Steps:             steps,
			CallsPerStep:      calls,
			DeliveredHex:      hex.EncodeToString(file),
			DeliveredSHA256:   hex.EncodeToString(fileSum[:]),
			CommitmentSHA256:  hex.EncodeToString(commitSHA[:]),
			InputSHA256:       hex.EncodeToString(inputSHA[:]),
			LeafCount:         leaves,
			OutputFilePathHex: pathHex,
			AnchorRootHex:     hex.EncodeToString(root[:]),
		})
	}
	addImageAnchor("image_n1_steps20_calls1", 20, 1, png0)
	addImageAnchor("image_n2_multipng_steps24_calls1", 24, 1, multiPNG)

	speechEntry := imgvid.Entry{
		Kind: "speech",
		Speech: &imgvid.SpeechEntry{
			Input:        "phonemes",
			Alphabet:     "abc",
			SampleRate:   24000,
			Channels:     1,
			ChunkSamples: 100,
			Voices:       []string{"v1"},
		},
	}
	speechReq := imgvid.Request{
		Model:     "f5-tts",
		RequestID: reqIDHex,
		Seed:      1,
		Speech:    &imgvid.SpeechRequest{MaxUnits: 64, Phonemes: "abc", Voice: "v1"},
	}
	spRoot, spPath, spLeaves, err := imgvid.MM7AnchorTree(speechEntry, speechReq, wavBytes, commitSHA)
	if err != nil {
		t.Fatal(err)
	}
	spPathHex := make([]string, len(spPath))
	for i, p := range spPath {
		spPathHex[i] = hex.EncodeToString(p[:])
	}
	wavSum := sha256.Sum256(wavBytes)
	anchorCases = append(anchorCases, mm7AnchorTreeGoldenVector{
		Name:              "speech_24khz_250frames_chunk100",
		Kind:              "speech",
		RequestID:         reqIDHex,
		SampleRate:        24000,
		Channels:          1,
		ChunkSamples:      100,
		DeliveredHex:      hex.EncodeToString(wavBytes),
		DeliveredSHA256:   hex.EncodeToString(wavSum[:]),
		CommitmentSHA256:  hex.EncodeToString(commitSHA[:]),
		LeafCount:         spLeaves,
		OutputFilePathHex: spPathHex,
		AnchorRootHex:     hex.EncodeToString(spRoot[:]),
	})

	// TRUEOPEN_V1_FACE_STEP_SAMPLE_V1 golden vectors across (image_idx, face_idx, face_effective_steps).
	faceSpecs := []struct {
		name               string
		imgIdx             uint32
		faceIdx            uint32
		faceEffectiveSteps uint64
	}{
		{"n1_face0_eff7", 0, 0, 7},
		{"n1_face1_eff7", 0, 1, 7},
		{"n1_face2_eff7", 0, 2, 7},
		{"n2_img1_face0_eff7", 1, 0, 7},
		{"n2_img1_face1_eff20", 1, 1, 20},
		{"n1_face0_eff2", 0, 0, 2},
		{"n1_face0_eff1_singleton", 0, 0, 1},
	}
	var faceCases []mm7FaceSampleGoldenVector
	for _, fs := range faceSpecs {
		fRaw := imgvid.FaceStepPositions(posA, taskIDA, fs.imgIdx, fs.faceIdx)
		sampledFace, fErr := imgvid.SampleFaceSteps(posA, taskIDA, fs.imgIdx, fs.faceIdx, fs.faceEffectiveSteps)
		if fErr != nil {
			t.Fatal(fErr)
		}
		faceCases = append(faceCases, mm7FaceSampleGoldenVector{
			Name:               fs.name,
			StepSeedHex:        hex.EncodeToString(stepSeed[:]),
			TaskIDHex:          reqIDHex,
			MainPositions:      [2]string{strconv.FormatUint(posA[0], 10), strconv.FormatUint(posA[1], 10)},
			ImageIdx:           fs.imgIdx,
			FaceIdx:            fs.faceIdx,
			FaceEffectiveSteps: fs.faceEffectiveSteps,
			FaceRawPositions:   [2]string{strconv.FormatUint(fRaw[0], 10), strconv.FormatUint(fRaw[1], 10)},
			SampledFaceSteps:   sampledFace,
		})
	}

	return mm7GoldenVectorDoc{
		Schema:            "trueopen.mm7.rework3.golden_vectors.v1",
		StepPositionsDom:  StepPositionsDomain,
		FaceStepSampleDom: imgvid.FaceStepSampleDomain,
		PanelVoteCases:    panelCases,
		SpeechVoteCases:   speechCases,
		AnchorTreeCases:   anchorCases,
		FaceSampleCases:   faceCases,
	}
}

func TestMM7GoldenVectors(t *testing.T) {
	computed := buildMM7GoldenVectorDoc(t)
	computedJSON, err := json.MarshalIndent(computed, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	computedJSON = append(computedJSON, '\n')

	if writePath := os.Getenv("MM7_WRITE_GOLDEN_VECTORS"); writePath != "" {
		if err := os.MkdirAll(filepath.Dir(writePath), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(writePath, computedJSON, 0o644); err != nil {
			t.Fatal(err)
		}
	}

	goldenPath := filepath.Join("testdata", "mm7_rework3_golden_vectors.json")
	storedJSON, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read %s: %v", goldenPath, err)
	}
	if !bytes.Equal(storedJSON, computedJSON) {
		t.Fatalf("golden vectors in %s drifted from deterministic Go derivation", goldenPath)
	}

	// Independently replay every stored vector entry through VerifyMM7AnchorRoot,
	// PanelVote/SpeechPanelVote -> StepSlots, and SampleFaceSteps.
	var stored mm7GoldenVectorDoc
	if err := json.Unmarshal(storedJSON, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.StepPositionsDom != "TRUEOPEN_V1_STEP_SAMPLE_POSITIONS_V1" {
		t.Fatalf("unexpected step_positions_domain %q", stored.StepPositionsDom)
	}
	if stored.FaceStepSampleDom != "TRUEOPEN_V1_FACE_STEP_SAMPLE_V1" {
		t.Fatalf("unexpected face_step_sample_domain %q", stored.FaceStepSampleDom)
	}
	for _, ac := range stored.AnchorTreeCases {
		deliv, err := hex.DecodeString(ac.DeliveredHex)
		if err != nil {
			t.Fatal(err)
		}
		commitBytes, err := hex.DecodeString(ac.CommitmentSHA256)
		if err != nil || len(commitBytes) != 32 {
			t.Fatal("invalid commitment_sha256")
		}
		var commit32, wantRoot32 [32]byte
		copy(commit32[:], commitBytes)
		rootBytes, _ := hex.DecodeString(ac.AnchorRootHex)
		copy(wantRoot32[:], rootBytes)

		var entry imgvid.Entry
		var req imgvid.Request
		if ac.Kind == "speech" {
			entry = imgvid.Entry{
				Kind: "speech",
				Speech: &imgvid.SpeechEntry{
					Input:        "phonemes",
					Alphabet:     "abc",
					SampleRate:   ac.SampleRate,
					Channels:     ac.Channels,
					ChunkSamples: ac.ChunkSamples,
					Voices:       []string{"v1"},
				},
			}
			req = imgvid.Request{Model: "f5-tts", RequestID: ac.RequestID, Speech: &imgvid.SpeechRequest{MaxUnits: 64, Phonemes: "abc", Voice: "v1"}}
		} else {
			entry = imgvid.Entry{Kind: "image", CallsPerStep: ac.CallsPerStep}
			req = imgvid.Request{Model: "flux-dev-fp8", RequestID: ac.RequestID, Steps: ac.Steps}
		}
		var inOpt [][32]byte
		if ac.InputSHA256 != "" {
			inBytes, err := hex.DecodeString(ac.InputSHA256)
			if err != nil || len(inBytes) != 32 {
				t.Fatalf("%s: invalid input_sha256", ac.Name)
			}
			var in32 [32]byte
			copy(in32[:], inBytes)
			inOpt = append(inOpt, in32)
		}
		gotRoot, _, gotLeaves, err := imgvid.MM7AnchorTree(entry, req, deliv, commit32, inOpt...)
		if err != nil || gotRoot != wantRoot32 || gotLeaves != ac.LeafCount {
			t.Fatalf("%s: MM7AnchorTree mismatch", ac.Name)
		}
	}
	for _, fc := range stored.FaceSampleCases {
		seed, _ := hex.DecodeString(fc.StepSeedHex)
		tid, err := ParseTaskID(fc.TaskIDHex)
		if err != nil {
			t.Fatal(err)
		}
		p0, _ := strconv.ParseUint(fc.MainPositions[0], 10, 64)
		p1, _ := strconv.ParseUint(fc.MainPositions[1], 10, 64)
		gotPos, err := StepPositions(seed, tid)
		if err != nil || gotPos != [2]uint64{p0, p1} {
			t.Fatalf("%s: StepPositions mismatch", fc.Name)
		}
		fp0, _ := strconv.ParseUint(fc.FaceRawPositions[0], 10, 64)
		fp1, _ := strconv.ParseUint(fc.FaceRawPositions[1], 10, 64)
		if gotFacePos := imgvid.FaceStepPositions(gotPos, tid, fc.ImageIdx, fc.FaceIdx); gotFacePos != [2]uint64{fp0, fp1} {
			t.Fatalf("%s: FaceStepPositions mismatch: %v != [%d, %d]", fc.Name, gotFacePos, fp0, fp1)
		}
		gotSteps, err := imgvid.SampleFaceSteps(gotPos, tid, fc.ImageIdx, fc.FaceIdx, fc.FaceEffectiveSteps)
		if err != nil || len(gotSteps) != len(fc.SampledFaceSteps) {
			t.Fatalf("%s: SampleFaceSteps err=%v len=%d", fc.Name, err, len(gotSteps))
		}
		for i := range gotSteps {
			if gotSteps[i] != fc.SampledFaceSteps[i] {
				t.Fatalf("%s: SampleFaceSteps[%d]=%d, want %d", fc.Name, i, gotSteps[i], fc.SampledFaceSteps[i])
			}
		}
	}
}

// TestMM7ComputeDeadlineFromMeasuredBlockTimeAndZeroImpactOnTextAndVideo verifies F-4 / 中-4:
//  1. Engine removes the blanket wall-clock WithTimeout so Text and Video (ivcw)
//     verification keep 100% pure height-bounded cancellation and are NEVER
//     cancelled early when blocks take 2.5s/block.
//  2. MM7 step checkers receive accurate CORTEX_CHECKER_DEADLINE_UNIX computed
//     from measured on-chain block header timestamps (e.g., 1.15s/block when
//     Config.BlockInterval == 0), falling back without assuming 1s/block when
//     < 2 blocks exist on chain.
func TestMM7ComputeDeadlineFromMeasuredBlockTimeAndZeroImpactOnTextAndVideo(t *testing.T) {
	t80 := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	t100 := t80.Add(20 * 1150 * time.Millisecond) // 1.15s/block across heights 80..100
	fixedNow := time.Date(2026, 12, 16, 10, 0, 1, 0, time.UTC)

	chain := &deadlineHeightChain{
		times: map[uint64]time.Time{
			1:   t80.Add(-79 * 1150 * time.Millisecond),
			80:  t80,
			100: t100,
		},
	}
	chain.h.Store(100)

	// (a) When BlockInterval == 0 and < 2 blocks exist on chain, never assume 1s/block!
	eGenesis := &Engine{
		cfg:   Config{ReportMarginBlocks: 15, BlockInterval: 0, Now: func() time.Time { return fixedNow }},
		chain: chain,
	}
	if _, ok := eGenesis.MM7ComputeDeadline(context.Background(), 1, 21); ok {
		t.Fatal("expected < 2 blocks with BlockInterval == 0 to report no synthetic 1s/block deadline")
	}

	// (b) When BlockInterval == 0 at height 100, measure (t100 - t80) / 20 = 1.15s/block!
	// 20 remaining blocks (limit 120 - height 100) => 20 * 1.15s = 23s (NOT 20s!).
	eMeasured := &Engine{
		cfg:   Config{ReportMarginBlocks: 15, BlockInterval: 0, PollEvery: 50 * time.Millisecond, Now: func() time.Time { return fixedNow }},
		chain: chain,
	}
	limit := attemptLimit(100, 135, eMeasured.cfg.ReportMarginBlocks) // 120
	dl, ok := eMeasured.MM7ComputeDeadline(context.Background(), 100, limit)
	if !ok || dl.Sub(fixedNow) != 23*time.Second {
		t.Fatalf("measured MM7ComputeDeadline budget = %v (ok=%v), want exact 23s (20 * 1.15s)", dl.Sub(fixedNow), ok)
	}

	// (c) Configured BlockInterval override (2s/block => 40s) still works for MM7.
	eConfigured := &Engine{
		cfg:   Config{ReportMarginBlocks: 15, BlockInterval: 2 * time.Second, Now: func() time.Time { return fixedNow }},
		chain: chain,
	}
	dlCfg, okCfg := eConfigured.MM7ComputeDeadline(context.Background(), 100, limit)
	if !okCfg || dlCfg.Sub(fixedNow) != 40*time.Second {
		t.Fatalf("configured MM7ComputeDeadline budget = %v (ok=%v), want 40s", dlCfg.Sub(fixedNow), okCfg)
	}

	if runtime.GOOS == "windows" {
		return
	}

	// (d) Verify Text & Video (ivcw) do NOT get cancelled early when blocks take 2.5s/block,
	// whereas MM7 step checker receives accurate CORTEX_CHECKER_DEADLINE_UNIX from measured 1.15s/block!
	slowBlockChain := &deadlineHeightChain{
		times: map[uint64]time.Time{
			80:  t80,
			100: t80.Add(20 * 2500 * time.Millisecond), // 2.5s/block!
		},
	}
	slowBlockChain.h.Store(100)
	eSlow := &Engine{
		cfg:   Config{ReportMarginBlocks: 3, BlockInterval: 0, PollEvery: 50 * time.Millisecond},
		chain: slowBlockChain,
	}
	// Only 1 block remaining before limit (limit = 101, height stays at 100 because 1 block takes 2.5s).
	// Under the old blanket 1s/block WithTimeout, any Compute taking > 1.0s was killed at 1.0s!
	tightCtx, tightCancel := eSlow.untilHeight(context.Background(), 101)
	defer tightCancel()
	if _, hasDL := tightCtx.Deadline(); hasDL {
		t.Fatal("Engine.untilHeight must NOT attach any wall-clock Deadline to Text or Video computeCtx")
	}

	// Simulate Text Compute taking 1.3s while height stays 100 (< 101 at 2.5s/block): MUST NOT cancel!
	select {
	case <-time.After(1300 * time.Millisecond):
	case <-tightCtx.Done():
		t.Fatalf("Text compute context cancelled early before chain reached limit height: %v", tightCtx.Err())
	}

	// Build a registry with both a Video entry (ivcw) and an MM7 P1 entry (illustrious-xl),
	// and run StepComputer -> Decide -> real child process script for both!
	rawReg := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("6e", 32) + `",
  "models": {
    "wan-video": {
      "kind": "video",
      "calls_per_step": 2,
      "guidance_milli_min": 5000,
      "guidance_milli_max": 5000,
      "specs": [{"width": 832, "height": 480, "frames": 17, "steps": 20, "batch_cap": 1, "work_units": 500}]
    },
    "illustrious-xl": {
      "kind": "image",
      "worker_model": "illustrious-xl",
      "anchor_tree_version": "ivc1_p1_v21",
      "calls_per_step": 2,
      "guidance_milli_min": 7000,
      "guidance_milli_max": 7000,
      "specs": [{"width": 1024, "height": 1024, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 420}]
    }
  }
}`)
	reg, err := imgvid.ParseRegistry(rawReg)
	if err != nil {
		t.Fatal(err)
	}
	vidRegHash, err := imgvid.ModelID(reg.EnvClassID, reg.Models["wan-video"])
	if err != nil {
		t.Fatal(err)
	}
	mm7RegHash, err := imgvid.ModelID(reg.EnvClassID, reg.Models["illustrious-xl"])
	if err != nil {
		t.Fatal(err)
	}

	vidIn := stepInput(t, addr(t, 0xC1), sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION)
	vidTaskHex := hex.EncodeToString(vidIn.TaskID[:])
	dir := t.TempDir()
	vidEnvFile := filepath.Join(dir, "video_deadline.env")
	vidScript := filepath.Join(dir, "ivcw")
	// Video checker sleeps 1.2s (> old 1.0s blanket timeout when 1 block left at 2.5s/block) and records CORTEX_CHECKER_DEADLINE_UNIX.
	if err := os.WriteFile(vidScript, []byte("#!/bin/sh\nprintf '%s' \"$CORTEX_CHECKER_DEADLINE_UNIX\" > "+vidEnvFile+"\nsleep 1.2\n"+
		"echo '{\"request_id\":\""+vidTaskHex+"\",\"vote\":\"PASS\",\"kind\":null}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	vidChecker := imgvid.NewChecker(vidScript, nil, dir, filepath.Join(dir, "vid-work"))
	vidChecker.RegistrySHA256 = reg.SHA256

	vidOrderBytes := []byte(`{"prompt":"waves","negative_prompt":"","seed":"7","guidance_milli":5000}`)
	vidOutBytes := []byte("mp4-bytes")
	vidOutSum := sha256.Sum256(vidOutBytes)
	vidIn.Facts.Receipt.GeneratedTokenCount = 500
	vidIn.Facts.Receipt.OutputHash = vidOutSum[:]
	vidIn.Bundle.Files[0].Data = vidOrderBytes
	vidIn.Bundle.Files[1].Data = vidOutBytes
	vidIn.CurrentHeight = 100
	vidIn.ComputeLimit = 101
	vidIn.MM7DeadlineFunc = func(dctx context.Context) (time.Time, bool) {
		// Even if a short 200ms deadline were returned here, Video MUST ignore MM7DeadlineFunc!
		return time.Now().Add(200 * time.Millisecond), true
	}

	vidStore := testPanelFileStore{dir: filepath.Join(dir, "vid-store")}
	vidStep := StepComputer{
		Profiles: stepProfiles{regHash: vidRegHash},
		Seed:     seedFixed,
		Decide: func(cctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			return imgvid.Decide(cctx, task, reg, m, vidStore, vidChecker)
		},
	}
	if _, err := vidStep.Compute(tightCtx, vidIn); err != nil {
		t.Fatalf("Video Compute was cancelled or failed at 2.5s/block: %v", err)
	}
	vidEnvRaw, err := os.ReadFile(vidEnvFile)
	if err != nil || strings.TrimSpace(string(vidEnvRaw)) != "" {
		t.Fatalf("Video checker must NOT receive CORTEX_CHECKER_DEADLINE_UNIX, got %q (err=%v)", vidEnvRaw, err)
	}

	// Now run MM7 P1 entry with BlockInterval == 0 and measured 1.15s/block (20 blocks = 23s):
	// checker MUST receive accurate CORTEX_CHECKER_DEADLINE_UNIX (~now + 23s)!
	mm7In := stepInput(t, addr(t, 0xC2), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION)
	mm7TaskHex := hex.EncodeToString(mm7In.TaskID[:])
	mm7EnvFile := filepath.Join(dir, "mm7_deadline.env")
	mm7Script := filepath.Join(dir, "mm7_v1_cli.py")
	if err := os.WriteFile(mm7Script, []byte("#!/bin/sh\nprintf '%s' \"$CORTEX_CHECKER_DEADLINE_UNIX\" > "+mm7EnvFile+"\n"+
		"echo '{\"request_id\":\""+mm7TaskHex+"\",\"vote\":\"PASS\",\"kind\":null}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	mm7Checker := imgvid.NewChecker(mm7Script, nil, dir, filepath.Join(dir, "mm7-work"))
	mm7Checker.RegistrySHA256 = reg.SHA256

	eRealClock := &Engine{
		cfg:   Config{ReportMarginBlocks: 15, BlockInterval: 0, PollEvery: 50 * time.Millisecond},
		chain: chain, // 1.15s/block measured from BlockTime(100) - BlockTime(80)
	}
	mm7OrderBytes := []byte(`{"prompt":"1girl","negative_prompt":"","seed":"7","guidance_milli":7000}`)
	mm7OutBytes := []byte("png-bytes")
	mm7OutSum := sha256.Sum256(mm7OutBytes)
	mm7In.Facts.Receipt.GeneratedTokenCount = 420
	mm7In.Facts.Receipt.OutputHash = mm7OutSum[:]
	mm7In.Bundle.Files[0].Data = mm7OrderBytes
	mm7In.Bundle.Files[1].Data = mm7OutBytes
	mm7In.CurrentHeight = 100
	mm7In.ComputeLimit = 120 // 20 blocks * 1.15s = 23s
	mm7In.MM7DeadlineFunc = func(dctx context.Context) (time.Time, bool) {
		return eRealClock.MM7ComputeDeadline(dctx, 100, 120)
	}

	mm7Store := testPanelFileStore{dir: filepath.Join(dir, "mm7-store")}
	mm7Step := StepComputer{
		Profiles: stepProfiles{regHash: mm7RegHash},
		Seed:     seedFixed,
		Decide: func(cctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			return imgvid.Decide(cctx, task, reg, m, mm7Store, mm7Checker)
		},
	}
	before := time.Now()
	if _, err := mm7Step.Compute(context.Background(), mm7In); err != nil {
		t.Fatalf("MM7 Compute failed: %v", err)
	}
	mm7EnvRaw, err := os.ReadFile(mm7EnvFile)
	if err != nil {
		t.Fatal(err)
	}
	gotUnix, err := strconv.ParseInt(strings.TrimSpace(string(mm7EnvRaw)), 10, 64)
	if err != nil {
		t.Fatalf("expected integer CORTEX_CHECKER_DEADLINE_UNIX for MM7, got %q: %v", mm7EnvRaw, err)
	}
	wantUnix := before.Add(23 * time.Second).Unix()
	if gotUnix < wantUnix-1 || gotUnix > wantUnix+2 {
		t.Fatalf("MM7 CORTEX_CHECKER_DEADLINE_UNIX = %d, want ~%d (now + 23s from measured 1.15s/block, NOT now + 20s)", gotUnix, wantUnix)
	}
}

type testPanelFileStore struct{ dir string }

func (s testPanelFileStore) Put(name string, content []byte) (string, error) {
	if err := os.MkdirAll(s.dir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(s.dir, name)
	return p, os.WriteFile(p, content, 0o600)
}

type deadlineHeightChain struct {
	h     atomic.Uint64
	times map[uint64]time.Time
}

func (c *deadlineHeightChain) Height(context.Context) (uint64, error) { return c.h.Load(), nil }
func (c *deadlineHeightChain) BlockTime(_ context.Context, height uint64) (time.Time, error) {
	ts, ok := c.times[height]
	if !ok {
		return time.Time{}, chainclient.ErrNotFound
	}
	return ts, nil
}
func (c *deadlineHeightChain) View(context.Context, [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	return nil, ErrTaskNotFound
}
func (c *deadlineHeightChain) Facts(context.Context, [32]byte) (Facts, error) {
	return Facts{}, ErrTaskNotFound
}

type heightCrossingComputer struct {
	fn func(ctx context.Context, in ComputeInput) (Sample, error)
}

func (c heightCrossingComputer) Compute(ctx context.Context, in ComputeInput) (Sample, error) {
	return c.fn(ctx, in)
}

// TestR6C4NonMM7ComputeNotCancelledAtComputeLimit verifies G-4 / R6-C4:
//  1. Text (non-MM7 Engine.Step -> Compute) is NOT cancelled when chain height
//     crosses computeLimit (deadline - ReportMarginBlocks) mid-Compute, matching
//     0ee8a0f:internal/v1verify/engine.go:737 and committing cleanly inside the
//     report-margin blocks;
//  2. Video (StepComputer -> imgvid.Decide -> ivcw) is NOT cancelled when chain
//     height crosses computeLimit mid-Verify;
//  3. MM7 P1 (StepComputer -> imgvid.Decide -> mm7_v1_cli.py) IS cancelled by
//     MM7UntilHeightFunc once chain height reaches computeLimit.
func TestR6C4NonMM7ComputeNotCancelledAtComputeLimit(t *testing.T) {
	// 1. End-to-end Engine.Step on non-MM7 Text duty: PrimaryCommitDeadlineHeight = 200,
	// ReportMarginBlocks = 10 -> computeLimit = 190. During Compute, chain height jumps
	// from 185 to 195 (> 190, < 200). Compute ctx MUST NOT cancel!
	f := newFixture(t)
	f.chain.mu.Lock()
	f.chain.height = 185
	f.chain.mu.Unlock()

	var observedComputeErr error
	customCompute := heightCrossingComputer{
		fn: func(ctx context.Context, in ComputeInput) (Sample, error) {
			if in.ComputeLimit != 190 {
				t.Fatalf("expected ComputeLimit=190 (200-10), got %d", in.ComputeLimit)
			}
			f.chain.mu.Lock()
			f.chain.height = 195 // crosses computeLimit=190 while still < deadline=200!
			f.chain.mu.Unlock()
			time.Sleep(80 * time.Millisecond)
			observedComputeErr = ctx.Err()
			if err := ctx.Err(); err != nil {
				return Sample{}, err
			}
			return f.compute.sample, nil
		},
	}
	e, err := New(
		Config{
			ChainID:            testChain,
			Operator:           f.me,
			FetchRetry:         3,
			ReportAfterBlocks:  4,
			ReportMarginBlocks: 10,
			RevealWarnBlocks:   30,
			PollEvery:          15 * time.Millisecond,
		},
		f.chain,
		f.fetch,
		customCompute,
		fakeIdentity{},
		f.tx,
		NewRecords(f.kv, func(err error) bool { return errors.Is(err, errMemNotFound) }),
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	f.engine = e
	f.track()
	f.step()
	if observedComputeErr != nil {
		t.Fatalf("R6-C4: non-MM7 Text Compute ctx was cancelled at computeLimit: %v", observedComputeErr)
	}
	if got := f.record().Stage; got != StageCommitted {
		t.Fatalf("R6-C4: expected non-MM7 Text task to reach StageCommitted in margin blocks, got %s", got)
	}
	if len(f.tx.commits) != 1 {
		t.Fatalf("R6-C4: expected 1 commit submitted in margin blocks, got %d", len(f.tx.commits))
	}

	if runtime.GOOS == "windows" {
		return
	}

	// 2. Video (ivcw) vs MM7 (P1) when chain height crosses computeLimit mid-Verify!
	rawReg := []byte(`{
  "format": "ivc-registry-1",
  "env_class_id": "` + strings.Repeat("7f", 32) + `",
  "models": {
    "wan-video": {
      "kind": "video",
      "calls_per_step": 2,
      "guidance_milli_min": 5000,
      "guidance_milli_max": 5000,
      "specs": [{"width": 832, "height": 480, "frames": 17, "steps": 20, "batch_cap": 1, "work_units": 500}]
    },
    "illustrious-xl": {
      "kind": "image",
      "worker_model": "illustrious-xl",
      "anchor_tree_version": "ivc1_p1_v21",
      "calls_per_step": 2,
      "guidance_milli_min": 7000,
      "guidance_milli_max": 7000,
      "specs": [{"width": 1024, "height": 1024, "frames": null, "steps": 24, "batch_cap": 1, "work_units": 750}]
    }
  }
}`)
	reg, err := imgvid.ParseRegistry(rawReg)
	if err != nil {
		t.Fatal(err)
	}
	vidRegHash, _ := imgvid.ModelID(reg.EnvClassID, reg.Models["wan-video"])
	mm7RegHash, _ := imgvid.ModelID(reg.EnvClassID, reg.Models["illustrious-xl"])

	hChain := &deadlineHeightChain{}
	hChain.h.Store(185)
	hEngine := &Engine{
		cfg:   Config{ReportMarginBlocks: 10, PollEvery: 15 * time.Millisecond},
		chain: hChain,
	}

	dir := t.TempDir()
	// Video checker sleeps 200ms while chain jumps to 195 (>= computeLimit 190): MUST SUCCEED!
	vidIn := stepInput(t, addr(t, 0xD1), sharedv1.TaskType_TASK_TYPE_VIDEO_GENERATION)
	vidTaskHex := hex.EncodeToString(vidIn.TaskID[:])
	vidScript := filepath.Join(dir, "ivcw")
	if err := os.WriteFile(vidScript, []byte("#!/bin/sh\nsleep 0.2\necho '{\"request_id\":\""+vidTaskHex+"\",\"vote\":\"PASS\",\"kind\":null}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	vidChecker := imgvid.NewChecker(vidScript, nil, dir, filepath.Join(dir, "vid-work"))
	vidChecker.RegistrySHA256 = reg.SHA256
	vidOut := []byte("mp4-bytes")
	vidOutSum := sha256.Sum256(vidOut)
	vidIn.Facts.Receipt.GeneratedTokenCount = 500
	vidIn.Facts.Receipt.OutputHash = vidOutSum[:]
	vidIn.Bundle.Files[0].Data = []byte(`{"prompt":"waves","negative_prompt":"","seed":"7","guidance_milli":5000}`)
	vidIn.Bundle.Files[1].Data = vidOut
	vidIn.CurrentHeight = 185
	vidIn.ComputeLimit = 190
	vidIn.MM7UntilHeightFunc = func(dctx context.Context) (context.Context, context.CancelFunc) {
		return hEngine.untilHeight(dctx, 190)
	}

	go func() {
		time.Sleep(40 * time.Millisecond)
		hChain.h.Store(195) // crosses computeLimit=190 while ivcw is sleeping!
	}()
	vidStep := StepComputer{
		Profiles: stepProfiles{regHash: vidRegHash},
		Seed:     seedFixed,
		Decide: func(cctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			return imgvid.Decide(cctx, task, reg, m, testPanelFileStore{dir: filepath.Join(dir, "vid-store")}, vidChecker)
		},
	}
	if _, err := vidStep.Compute(context.Background(), vidIn); err != nil {
		t.Fatalf("R6-C4: Video ivcw Compute was wrongly cancelled when height crossed computeLimit: %v", err)
	}

	// MM7 P1 checker sleeps 2s while chain is already at 195 (>= computeLimit 190): MUST CANCEL promptly!
	mm7In := stepInput(t, addr(t, 0xD2), sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION)
	mm7TaskHex := hex.EncodeToString(mm7In.TaskID[:])
	mm7Script := filepath.Join(dir, "mm7_v1_cli.py")
	if err := os.WriteFile(mm7Script, []byte("#!/bin/sh\nsleep 2\necho '{\"request_id\":\""+mm7TaskHex+"\",\"vote\":\"PASS\",\"kind\":null}'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	mm7Checker := imgvid.NewChecker(mm7Script, nil, dir, filepath.Join(dir, "mm7-work"))
	mm7Checker.RegistrySHA256 = reg.SHA256
	mm7Out := []byte("png-bytes")
	mm7OutSum := sha256.Sum256(mm7Out)
	mm7In.Facts.Receipt.GeneratedTokenCount = 750
	mm7In.Facts.Receipt.OutputHash = mm7OutSum[:]
	mm7In.Bundle.Files[0].Data = []byte(`{"prompt":"1girl","negative_prompt":"","seed":"7","guidance_milli":7000}`)
	mm7In.Bundle.Files[1].Data = mm7Out
	mm7In.CurrentHeight = 185
	mm7In.ComputeLimit = 190
	mm7In.MM7UntilHeightFunc = func(dctx context.Context) (context.Context, context.CancelFunc) {
		return hEngine.untilHeight(dctx, 190)
	}
	mm7Step := StepComputer{
		Profiles: stepProfiles{regHash: mm7RegHash},
		Seed:     seedFixed,
		Decide: func(cctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
			return imgvid.Decide(cctx, task, reg, m, testPanelFileStore{dir: filepath.Join(dir, "mm7-store")}, mm7Checker)
		},
	}
	t0 := time.Now()
	if _, err := mm7Step.Compute(context.Background(), mm7In); err == nil {
		t.Fatal("expected MM7 Compute to cancel once chain height >= computeLimit")
	}
	if elapsed := time.Since(t0); elapsed > 1200*time.Millisecond {
		t.Fatalf("MM7 Compute cancellation took too long (%v)", elapsed)
	}
}
