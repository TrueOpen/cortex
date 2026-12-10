package imgvid

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// buildRFC6962Tree builds a full RFC 6962 Merkle tree over leaves and returns (root, auditPathForIndex).
func buildRFC6962Tree(leaves [][32]byte, targetIdx int) ([32]byte, [][32]byte) {
	type sub func(lo, hi int) [32]byte
	var hashRange sub
	hashRange = func(lo, hi int) [32]byte {
		n := hi - lo
		if n == 1 {
			return leaves[lo]
		}
		k := 1
		for k*2 < n {
			k *= 2
		}
		return nodeHash(hashRange(lo, lo+k), hashRange(lo+k, hi))
	}
	var pathOf func(lo, hi, idx int) [][32]byte
	pathOf = func(lo, hi, idx int) [][32]byte {
		n := hi - lo
		if n == 1 {
			return nil
		}
		k := 1
		for k*2 < n {
			k *= 2
		}
		if idx-lo < k {
			subPath := pathOf(lo, lo+k, idx)
			return append(subPath, hashRange(lo+k, hi))
		}
		subPath := pathOf(lo+k, hi, idx)
		return append(subPath, hashRange(lo, lo+k))
	}
	return hashRange(0, len(leaves)), pathOf(0, len(leaves), targetIdx)
}

func makeSingleModelRegistry(t *testing.T, modelName string, entryMap map[string]any) (Registry, string) {
	t.Helper()
	entryRaw, err := json.Marshal(entryMap)
	if err != nil {
		t.Fatal(err)
	}
	envClass := []byte(`{"code":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","gpu":{"name":"L40S","sm_count":142}}`)
	envSum := sha256.Sum256(envClass)
	envClassID := hex.EncodeToString(envSum[:])
	regHash, err := ModelID(envClassID, entryRaw)
	if err != nil {
		t.Fatal(err)
	}
	regDoc, err := json.Marshal(map[string]any{
		"format":       RegistryFormat,
		"env_class_id": envClassID,
		"env_class":    json.RawMessage(envClass),
		"models": map[string]json.RawMessage{
			modelName: entryRaw,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	reg, err := ParseRegistry(regDoc)
	if err != nil {
		t.Fatal(err)
	}
	return reg, regHash
}

func TestQwenCloneVoicePromptSHA256ADR0047AndLegacyCompatibility(t *testing.T) {
	validSHA := strings.Repeat("a1b2c3d4", 8)
	taskID := strings.Repeat("cd", 32)

	// 1. ADR-0047 policy on qwen-clone (matching imgvid-check/ivc_audio/registry.py where spk_emb_abs_max is null).
	adrReg, adrHash := makeSingleModelRegistry(t, "qwen3tts-clone", map[string]any{
		"kind":               "speech",
		"samples_per_frame":  1920,
		"delivery":           "wav-pcm16le-44",
		"speech": map[string]any{
			"input":               "qwen-clone",
			"voice_prompt_policy": "adr0047",
			"sample_rate":         24000,
			"channels":            1,
			"chunk_samples":       48000,
			"units":               "weighted-v1",
			"languages":           []string{"Auto", "Chinese", "English"},
			"voices":              []string{},
			"spk_emb_dim":         2048,
			"spk_emb_abs_max":     nil,
			"ref_frames":          []int{25, 150},
			"ref_text_max_units":  600,
			"codebook_size":       2048,
		},
		"specs": []map[string]any{
			{"max_units": 32, "batch_cap": 1, "max_frames": 136, "work_units": 50},
		},
	})

	// Reject inline voice_prompt under adr0047 policy.
	inlineInput := []byte(`{"text":"hello world","language":"English","seed":"42","voice_prompt":{"mode":"xvec","spk_emb":"AAAA"}}`)
	_, err := BuildRequest(adrReg, adrHash, 50, SpeechGeneration, taskID, inlineInput)
	var inErr *InputError
	if !errors.As(err, &inErr) || inErr.Reason != ReasonInlineVoicePromptForbidden {
		t.Fatalf("expected inline_voice_prompt_forbidden, got %v", err)
	}

	// Reject malformed voice_prompt_sha256 (uppercase or wrong length).
	badHashInput := []byte(`{"text":"hello world","language":"English","seed":"42","voice_prompt_sha256":"ABCD"}`)
	_, err = BuildRequest(adrReg, adrHash, 50, SpeechGeneration, taskID, badHashInput)
	if !errors.As(err, &inErr) || inErr.Reason != ReasonVoicePromptSHA256Invalid {
		t.Fatalf("expected voice_prompt_sha256_invalid, got %v", err)
	}

	// Valid ADR-0047 voice_prompt_sha256 request serializes without voice_prompt.
	validInput := []byte(`{"text":"hello world","language":"English","seed":"42","voice_prompt_sha256":"` + validSHA + `"}`)
	req, err := BuildRequest(adrReg, adrHash, 50, SpeechGeneration, taskID, validInput)
	if err != nil {
		t.Fatalf("BuildRequest valid ADR-0047 clone: %v", err)
	}
	if req.Speech == nil || req.Speech.VoicePromptSHA256 != validSHA || req.Speech.VoicePrompt != nil {
		t.Fatalf("unexpected SpeechRequest: %+v", req.Speech)
	}
	reqBytes, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(reqBytes, &rawMap); err != nil {
		t.Fatal(err)
	}
	if _, hasInline := rawMap["voice_prompt"]; hasInline {
		t.Fatalf("serialized request must not carry voice_prompt: %s", reqBytes)
	}
	if got := rawMap["voice_prompt_sha256"]; got != validSHA {
		t.Fatalf("voice_prompt_sha256 = %v, want %s", got, validSHA)
	}
	var roundtrip Request
	if err := json.Unmarshal(reqBytes, &roundtrip); err != nil {
		t.Fatalf("UnmarshalJSON roundtrip: %v", err)
	}
	if roundtrip.Speech == nil || roundtrip.Speech.VoicePromptSHA256 != validSHA {
		t.Fatalf("roundtrip lost VoicePromptSHA256: %+v", roundtrip.Speech)
	}

	// 2. qwen-clone-cas form also enforces ADR-0047 policy automatically.
	casReg, casHash := makeSingleModelRegistry(t, "qwen3tts-clone-cas", map[string]any{
		"kind":              "speech",
		"samples_per_frame": 1920,
		"speech": map[string]any{
			"input":         "qwen-clone-cas",
			"sample_rate":   24000,
			"channels":      1,
			"chunk_samples": 48000,
			"units":         "weighted-v1",
			"languages":     []string{"English"},
		},
		"specs": []map[string]any{
			{"max_units": 32, "batch_cap": 1, "max_frames": 136, "work_units": 50},
		},
	})
	if _, err := BuildRequest(casReg, casHash, 50, SpeechGeneration, taskID, inlineInput); !errors.As(err, &inErr) || inErr.Reason != ReasonInlineVoicePromptForbidden {
		t.Fatalf("qwen-clone-cas expected inline_voice_prompt_forbidden, got %v", err)
	}
	if _, err := BuildRequest(casReg, casHash, 50, SpeechGeneration, taskID, validInput); err != nil {
		t.Fatalf("qwen-clone-cas valid input failed: %v", err)
	}

	// 3. Unannotated v0.4 qwen-clone registry (VoicePromptPolicy == "") supports voice_prompt_sha256 while keeping legacy rules.
	unannotatedReg, unannotatedHash := makeSingleModelRegistry(t, "qwen3tts-clone-v04", map[string]any{
		"kind":              "speech",
		"samples_per_frame": 1920,
		"speech": map[string]any{
			"input":              "qwen-clone",
			"sample_rate":        24000,
			"channels":           1,
			"chunk_samples":      48000,
			"units":              "weighted-v1",
			"languages":          []string{"English"},
			"spk_emb_dim":        2,
			"spk_emb_abs_max":    64,
			"codebook_size":      2048,
			"ref_frames":         []int{1, 10},
			"ref_text_max_units": 100,
		},
		"specs": []map[string]any{
			{"max_units": 32, "batch_cap": 1, "max_frames": 136, "work_units": 50},
		},
	})
	if _, err := BuildRequest(unannotatedReg, unannotatedHash, 50, SpeechGeneration, taskID, validInput); err != nil {
		t.Fatalf("unannotated qwen-clone failed on voice_prompt_sha256: %v", err)
	}

	// 4. 3-Verifier panel Decide passes voice_prompt_sha256 request with empty steps and votes PASS.
	dir := t.TempDir()
	opening := []byte("ATO-VOICE-OPENING")
	delivered := make([]byte, 44+1920*2)
	// Build canonical WAV header for 1ch 24000Hz, 1920 frames (3840 bytes).
	copy(delivered[0:4], "RIFF")
	delivered[4], delivered[5] = byte((36+3840)&0xff), byte(((36+3840)>>8)&0xff)
	copy(delivered[8:16], "WAVEfmt ")
	delivered[16] = 16
	delivered[20] = 1
	delivered[22] = 1
	delivered[24], delivered[25] = byte(24000&0xff), byte((24000>>8)&0xff)
	bps := 24000 * 2
	delivered[28], delivered[29] = byte(bps&0xff), byte((bps>>8)&0xff)
	delivered[32] = 2
	delivered[34] = 16
	copy(delivered[36:40], "data")
	delivered[40], delivered[41] = byte(3840&0xff), byte((3840>>8)&0xff)

	checker := &Checker{
		Program: "ivc_audio", RegistryDir: dir, WorkDir: dir,
		Run: func(_ context.Context, _ string, args []string) ([]byte, int, error) {
			var tasksPath string
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--tasks" {
					tasksPath = args[i+1]
				}
			}
			raw, err := os.ReadFile(tasksPath)
			if err != nil {
				t.Fatal(err)
			}
			var seen []VerifyTask
			if err := json.Unmarshal(raw, &seen); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1 || len(seen[0].Steps) != 0 || seen[0].Request.Speech == nil || seen[0].Request.Speech.VoicePromptSHA256 != validSHA {
				t.Fatalf("unexpected VerifyTask: %+v", seen)
			}
			return []byte(`{"request_id":"` + taskID + `","vote":"PASS","kind":null}`), 0, nil
		},
	}
	vote, err := Decide(context.Background(), PanelTask{
		TaskID:           taskID,
		RegistrationHash: adrHash,
		WorkUnits:        50,
		TaskType:         SpeechGeneration,
		Positions:        [2]uint64{11, 22},
		InputHash:        sha256.Sum256(validInput),
		OpeningHash:      sha256.Sum256(opening),
		OpeningSizeBytes: uint64(len(opening)),
		OutputHash:       sha256.Sum256(delivered),
		AnchorRoot:       sha256.Sum256([]byte("root")),
	}, adrReg, fakeMaterial{input: validInput, opening: opening, delivered: delivered}, fileStore{dir}, checker)
	if err != nil {
		t.Fatalf("Decide voice_prompt_sha256: %v", err)
	}
	if vote.Verdict != Passed || len(vote.Positions) != 2 || vote.Positions[0].Verdict != Passed || vote.Positions[1].Verdict != Passed {
		t.Fatalf("unexpected panel vote: %+v", vote)
	}
}

func TestSpeechTranscriptionASR1DeliveryAndPanelVerification(t *testing.T) {
	if mt, err := MediaTypeFor(SpeechTranscription); err != nil || mt != "application/json" {
		t.Fatalf("MediaTypeFor(SpeechTranscription) = %q, %v; want application/json", mt, err)
	}

	asrReg, asrHash := makeSingleModelRegistry(t, "whisper-large-v3-turbo", map[string]any{
		"kind":     "speech",
		"line":     "ASR-1",
		"engine":   "transcribe",
		"dtype":    "fp16",
		"delivery": "json-transcript-v1",
		"speech": map[string]any{
			"input":         "speech-transcribe-v1",
			"sample_rate":   16000,
			"channels":      1,
			"chunk_samples": 480000,
		},
		"transcribe": map[string]any{
			"languages":         []string{"auto", "en", "zh", "English", "Chinese"},
			"tasks":             []string{"transcribe", "translate"},
			"n_mels":            128,
			"chunk_seconds":     30,
			"temperature_milli": 0,
		},
		"specs": []map[string]any{
			{"max_chunks": 2, "batch_cap": 1, "work_units": 35},
			{"max_chunks": 10, "batch_cap": 1, "work_units": 160},
		},
	})

	audioSHA := strings.Repeat("7f", 32)
	taskID := strings.Repeat("5a", 32)

	// Input rejections: inline audio, non-zero temperature, bad hash, unsupported task, unregistered language.
	for _, tc := range []struct {
		raw        string
		wantInput  string
		wantReqErr string
	}{
		{`{"audio":"AAAA","audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":0}`, ReasonInlineAudioForbidden, ""},
		{`{"audio_sha256":"BAD","language":"en","task":"transcribe","temperature_milli":0}`, ReasonAudioHashFormat, ""},
		{`{"audio_sha256":"` + audioSHA + `","language":"en","task":"summarize","temperature_milli":0}`, ReasonTaskNotSupported, ""},
		{`{"audio_sha256":"` + audioSHA + `","language":"","task":"transcribe","temperature_milli":0}`, ReasonLanguageEmpty, ""},
		{`{"audio_sha256":"` + audioSHA + `","language":"en","task":"transcribe","temperature_milli":200}`, ReasonTemperatureMustBeZero, ""},
		{`{"audio_sha256":"` + audioSHA + `","language":"klingon","task":"transcribe","temperature_milli":0}`, "", ReasonLanguageNotRegistered},
	} {
		_, err := BuildRequest(asrReg, asrHash, 35, SpeechTranscription, taskID, []byte(tc.raw))
		if tc.wantInput != "" {
			var ie *InputError
			if !errors.As(err, &ie) || ie.Reason != tc.wantInput {
				t.Fatalf("input %s: got %v, want InputError %q", tc.raw, err, tc.wantInput)
			}
		} else {
			var re *RequestError
			if !errors.As(err, &re) || re.Reason != tc.wantReqErr {
				t.Fatalf("input %s: got %v, want RequestError %q", tc.raw, err, tc.wantReqErr)
			}
		}
	}

	// Valid 4-key ASR input -> exact 7-key ivc_audio request JSON.
	validASRInput := []byte(`{"audio_sha256":"` + audioSHA + `","language":"zh","task":"translate","temperature_milli":0}`)
	req, err := BuildRequest(asrReg, asrHash, 35, SpeechTranscription, taskID, validASRInput)
	if err != nil {
		t.Fatalf("BuildRequest ASR: %v", err)
	}
	rawReq, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var reqMap map[string]any
	if err := json.Unmarshal(rawReq, &reqMap); err != nil {
		t.Fatal(err)
	}
	if len(reqMap) != 7 || reqMap["model"] != "whisper-large-v3-turbo" || reqMap["max_chunks"] != float64(2) ||
		reqMap["request_id"] != taskID || reqMap["audio_sha256"] != audioSHA || reqMap["language"] != "zh" ||
		reqMap["task"] != "translate" || reqMap["temperature_milli"] != float64(0) {
		t.Fatalf("unexpected ASR request JSON (%d keys): %s", len(reqMap), rawReq)
	}

	// Build a canonical 2-segment .transcript.json and real 4-leaf ASR1 Merkle tree (head + 2 chunks + file = 4 leaves).
	transcript := []byte(`{"audio_sha256":"` + audioSHA + `","language":"en","model":"whisper-large-v3-turbo","segments":[{"chunk_index":0,"end_ms":30000,"start_ms":0,"text":"hello"},{"chunk_index":1,"end_ms":45000,"start_ms":30000,"text":"world"}],"task":"translate","text":"hello world"}`)
	fileLeaf, err := TranscribeFileLeafHash(taskID, transcript)
	if err != nil {
		t.Fatal(err)
	}
	leaves := [][32]byte{
		sha256.Sum256([]byte("asr-head")),
		sha256.Sum256([]byte("asr-chunk-0")),
		sha256.Sum256([]byte("asr-chunk-1")),
		fileLeaf,
	}
	root, auditPath := buildRFC6962Tree(leaves, len(leaves)-1)
	pathHex := make([]string, len(auditPath))
	for i, sib := range auditPath {
		pathHex[i] = hex.EncodeToString(sib[:])
	}
	fileSum := sha256.Sum256(transcript)
	openSum := sha256.Sum256([]byte("ATO1-opening"))
	commitment := ServiceCommitment{
		RequestID:      taskID,
		Root:           hex.EncodeToString(root[:]),
		NLeaves:        uint64(len(leaves)),
		OpeningSHA256:  hex.EncodeToString(openSum[:]),
		OpeningBytes:   12,
		FileSHA256:     hex.EncodeToString(fileSum[:]),
		FileBytes:      uint64(len(transcript)),
		MediaType:      "application/json",
		OutputFilePath: pathHex,
	}
	generated, err := commitment.Delivery(asrReg, req, SpeechTranscription, transcript)
	if err != nil {
		t.Fatalf("ASR ServiceCommitment.Delivery failed: %v", err)
	}
	if generated.AnchorRoot != root || generated.MediaType != "application/json" {
		t.Fatalf("unexpected generated delivery: %+v", generated)
	}

	// Verify 3 segments > spec.MaxChunks (2) is rejected!
	tooManySegs := []byte(`{"audio_sha256":"` + audioSHA + `","language":"en","model":"whisper-large-v3-turbo","segments":[{},{},{}],"task":"translate","text":"x"}`)
	tooManySum := sha256.Sum256(tooManySegs)
	badCommit := commitment
	badCommit.FileSHA256 = hex.EncodeToString(tooManySum[:])
	badCommit.FileBytes = uint64(len(tooManySegs))
	if _, err := badCommit.Delivery(asrReg, req, SpeechTranscription, tooManySegs); err == nil {
		t.Fatal("expected transcript exceeding max_chunks to be rejected")
	}

	// Verify ASR failure verdicts map to WorkerFailed and Decide passes steps=[] + Positions.
	for _, failKind := range []string{"mel", "tokens", "encoder_anchor", "margin_anchor"} {
		outcome, err := ClassifyVerdict("FAIL", failKind)
		if err != nil || outcome != WorkerFailed {
			t.Fatalf("ClassifyVerdict(FAIL, %q) = %v, %v; want WorkerFailed", failKind, outcome, err)
		}
		vote, err := SpeechPanelVote(VerifyResult{Vote: "FAIL", Kind: failKind}, [2]uint64{7, 19})
		if err != nil || vote.Verdict != WorkerFailed || len(vote.Positions) != 2 ||
			vote.Positions[0].Verdict != NoConsensus || vote.Positions[1].Verdict != NoConsensus {
			t.Fatalf("SpeechPanelVote(%q) = %+v, %v", failKind, vote, err)
		}
	}

	dir := t.TempDir()
	opening := []byte("ATO1-opening")
	checker := &Checker{
		Program: "ivc_audio", RegistryDir: dir, WorkDir: dir,
		Run: func(_ context.Context, _ string, args []string) ([]byte, int, error) {
			var tasksPath string
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--tasks" {
					tasksPath = args[i+1]
				}
			}
			raw, err := os.ReadFile(tasksPath)
			if err != nil {
				t.Fatal(err)
			}
			var seen []VerifyTask
			if err := json.Unmarshal(raw, &seen); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1 || len(seen[0].Steps) != 0 || len(seen[0].Positions) != 2 ||
				seen[0].Positions[0] != 99 || seen[0].Positions[1] != 101 {
				t.Fatalf("unexpected ASR VerifyTask: %+v", seen)
			}
			return []byte(`{"request_id":"` + taskID + `","vote":"PASS","kind":null,"sampled":[1]}`), 0, nil
		},
	}
	vote, err := Decide(context.Background(), PanelTask{
		TaskID:           taskID,
		RegistrationHash: asrHash,
		WorkUnits:        35,
		TaskType:         SpeechTranscription,
		Positions:        [2]uint64{99, 101},
		InputHash:        sha256.Sum256(validASRInput),
		OpeningHash:      openSum,
		OpeningSizeBytes: uint64(len(opening)),
		OutputHash:       fileSum,
		AnchorRoot:       root,
	}, asrReg, fakeMaterial{input: validASRInput, opening: opening, delivered: transcript}, fileStore{dir}, checker)
	if err != nil || vote.Verdict != Passed {
		t.Fatalf("Decide ASR PASS failed: vote=%+v err=%v", vote, err)
	}
}

func TestIVC4DistilledVideoGuidance1000And21LeafCommitmentAndPanel(t *testing.T) {
	ivc4Reg, ivc4Hash := makeSingleModelRegistry(t, "wan2.2-fastwan", map[string]any{
		"kind":               "video",
		"profile":            "ivc4",
		"cfg_rule":           "none",
		"calls_per_step":     1,
		"b_lat":              2,
		"w_warmup":           2,
		"guidance_milli_min": 1000,
		"guidance_milli_max": 20000,
		"specs": []map[string]any{
			{"width": 832, "height": 480, "frames": 121, "steps": 4, "batch_cap": 1, "work_units": 2200},
		},
	})

	input1000 := []byte(`{"prompt":"fastwan cinematic ocean","negative_prompt":"","seed":"77","guidance_milli":1000}`)
	// Default ParseInput (without entry) MUST preserve legacy <= 1000 rejection.
	if _, err := ParseInput(input1000); err == nil {
		t.Fatal("legacy ParseInput must continue rejecting guidance_milli == 1000")
	}

	taskID := strings.Repeat("4c", 32)
	req, err := BuildRequest(ivc4Reg, ivc4Hash, 2200, VideoGeneration, taskID, input1000)
	if err != nil {
		t.Fatalf("BuildRequest ivc4 guidance_milli=1000: %v", err)
	}
	if req.Guidance != 1.0 || req.Frames == nil || *req.Frames != 121 || req.Steps != 4 {
		t.Fatalf("unexpected ivc4 request: %+v", req)
	}
	// Below 1000 is still rejected.
	if _, err := BuildRequest(ivc4Reg, ivc4Hash, 2200, VideoGeneration, taskID,
		[]byte(`{"prompt":"x","negative_prompt":"","seed":"1","guidance_milli":999}`)); err == nil {
		t.Fatal("expected guidance_milli=999 rejected")
	}

	// Verify 21-leaf IVC4 tree (4 denoiser + 1 zlat + 15 chunks + 1 file = 21 leaves, file at index 20).
	leafCount, err := IVC4LeafCount(4, 1, 121, 2)
	if err != nil || leafCount != 21 {
		t.Fatalf("IVC4LeafCount = %d, %v; want 21", leafCount, err)
	}
	mp4Bytes := []byte("\x00\x00\x00\x18ftypmp42ivc4-distilled-video")
	fileLeaf, err := IVC4FileLeafHash(taskID, mp4Bytes)
	if err != nil {
		t.Fatal(err)
	}
	leaves := make([][32]byte, 21)
	for i := 0; i < 20; i++ {
		leaves[i] = sha256.Sum256([]byte{byte(i), 0x44})
	}
	leaves[20] = fileLeaf
	root, auditPath := buildRFC6962Tree(leaves, 20)
	pathHex := make([]string, len(auditPath))
	for i, sib := range auditPath {
		pathHex[i] = hex.EncodeToString(sib[:])
	}
	mp4Sum := sha256.Sum256(mp4Bytes)
	opening := []byte("IVC4-compact-latent-opening")
	openSum := sha256.Sum256(opening)

	commit := ServiceCommitment{
		RequestID:      taskID,
		Root:           hex.EncodeToString(root[:]),
		NLeaves:        21,
		OpeningSHA256:  hex.EncodeToString(openSum[:]),
		OpeningBytes:   uint64(len(opening)),
		FileSHA256:     hex.EncodeToString(mp4Sum[:]),
		FileBytes:      uint64(len(mp4Bytes)),
		MediaType:      "video/mp4",
		OutputFilePath: pathHex,
	}
	generated, err := commit.Delivery(ivc4Reg, req, VideoGeneration, mp4Bytes)
	if err != nil {
		t.Fatalf("ivc4 ServiceCommitment.Delivery: %v", err)
	}
	if generated.AnchorRoot != root {
		t.Fatalf("rebuilt root %x != %x", generated.AnchorRoot, root)
	}

	// Verify Decide sends BOTH Steps ([1, 3] for positions [17, 5] with steps=4) AND Positions ([17, 5]).
	dir := t.TempDir()
	checker := &Checker{
		Program: "ivc4", RegistryDir: dir, WorkDir: dir,
		Run: func(_ context.Context, _ string, args []string) ([]byte, int, error) {
			var tasksPath string
			for i := 0; i+1 < len(args); i++ {
				if args[i] == "--tasks" {
					tasksPath = args[i+1]
				}
			}
			raw, err := os.ReadFile(tasksPath)
			if err != nil {
				t.Fatal(err)
			}
			var seen []VerifyTask
			if err := json.Unmarshal(raw, &seen); err != nil {
				t.Fatal(err)
			}
			if len(seen) != 1 || len(seen[0].Steps) != 2 || seen[0].Steps[0] != 1 || seen[0].Steps[1] != 3 {
				t.Fatalf("unexpected Steps in ivc4 VerifyTask: %+v", seen)
			}
			if len(seen[0].Positions) != 2 || seen[0].Positions[0] != 17 || seen[0].Positions[1] != 5 {
				t.Fatalf("unexpected Positions in ivc4 VerifyTask: %+v", seen)
			}
			return []byte(`{"request_id":"` + taskID + `","vote":"PASS","kind":null,"sampled":[1,3],"replay":{"1":true,"3":true}}`), 0, nil
		},
	}
	vote, err := Decide(context.Background(), PanelTask{
		TaskID:           taskID,
		RegistrationHash: ivc4Hash,
		WorkUnits:        2200,
		TaskType:         VideoGeneration,
		Positions:        [2]uint64{17, 5},
		InputHash:        sha256.Sum256(input1000),
		OpeningHash:      openSum,
		OpeningSizeBytes: uint64(len(opening)),
		OutputHash:       mp4Sum,
		AnchorRoot:       root,
	}, ivc4Reg, fakeMaterial{input: input1000, opening: opening, delivered: mp4Bytes}, fileStore{dir}, checker)
	if err != nil || vote.Verdict != Passed {
		t.Fatalf("ivc4 Decide PASS failed: vote=%+v err=%v", vote, err)
	}

	// Verify HTTP Service.Verify sends Steps + Positions and parses response, and ClassifyVerdict handles all ivc4 FAIL kinds.
	verifySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body ServiceVerifyRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if len(body.Positions) != 2 || body.Positions[0] != 17 || body.Positions[1] != 5 || len(body.Steps) != 2 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"vote": map[string]any{"verdict": "REJECT"},
			"ivc":  map[string]any{"request_id": taskID, "vote": "FAIL", "kind": "yuv_psnr", "reason": "PSNR 28.4 < 36.0 dB"},
		})
	}))
	defer verifySrv.Close()

	svc := &Service{BaseURL: verifySrv.URL}
	ans, err := svc.Verify(context.Background(), ServiceVerifyRequest{
		Request:       req,
		Root:          hex.EncodeToString(root[:]),
		OpeningSHA256: hex.EncodeToString(openSum[:]),
		OpeningSize:   uint64(len(opening)),
		Steps:         []uint64{1, 3},
		Positions:     []uint64{17, 5},
	})
	if err != nil {
		t.Fatalf("Service.Verify: %v", err)
	}
	pv, err := PanelVote(ans.IVC, [2]uint64{17, 5}, 4)
	if err != nil || pv.Verdict != WorkerFailed || pv.Positions[0].Verdict != NoConsensus || pv.Positions[1].Verdict != NoConsensus {
		t.Fatalf("PanelVote yuv_psnr: %+v, %v", pv, err)
	}
	for _, k := range []string{"steps", "denoise", "vae_chunk", "mp4_container", "yuv_psnr", "opening", "structure", "frames", "file"} {
		out, err := ClassifyVerdict("FAIL", k)
		if err != nil || out != WorkerFailed {
			t.Fatalf("ClassifyVerdict(FAIL, %q) = %v, %v; want WorkerFailed", k, out, err)
		}
	}
}
