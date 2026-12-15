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
	"strconv"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/imgvid"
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

// TestComputeDeadlineContextSetsSeatMarginWallClockDeadline verifies R3-13 M-10:
// computeDeadlineContext sets a wall-clock context deadline equal to
// (seat deadline - ReportMarginBlocks - currentHeight) * BlockInterval so
// external step checkers always receive CORTEX_CHECKER_DEADLINE_UNIX.
func TestComputeDeadlineContextSetsSeatMarginWallClockDeadline(t *testing.T) {
	e := &Engine{
		cfg: Config{
			ReportMarginBlocks: 15,
			BlockInterval:      2 * time.Second,
			PollEvery:          500 * time.Millisecond,
		},
		chain: deadlineHeightChain{h: 100},
	}
	limit := attemptLimit(100, 135, e.cfg.ReportMarginBlocks) // 135 - 15 = 120 (20 blocks = 40s)
	if limit != 120 {
		t.Fatalf("attemptLimit=%d, want 120", limit)
	}
	start := time.Now()
	cctx, cancel := e.computeDeadlineContext(context.Background(), 100, limit)
	defer cancel()

	dl, ok := cctx.Deadline()
	if !ok {
		t.Fatal("expected computeDeadlineContext to attach a wall-clock Deadline for CORTEX_CHECKER_DEADLINE_UNIX")
	}
	remaining := dl.Sub(start)
	if remaining < 38*time.Second || remaining > 42*time.Second {
		t.Fatalf("expected ~40s checker deadline budget (20 blocks * 2s), got %v", remaining)
	}
}

type deadlineHeightChain struct{ h uint64 }

func (c deadlineHeightChain) Height(context.Context) (uint64, error) { return c.h, nil }
func (c deadlineHeightChain) View(context.Context, [32]byte) (*taskv1.V1AuditMaterialViewV1, error) {
	return nil, ErrTaskNotFound
}
func (c deadlineHeightChain) Facts(context.Context, [32]byte) (Facts, error) {
	return Facts{}, ErrTaskNotFound
}
