package nodewire_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/wirevectors"
)

// wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1 section 4.1: the generation params of
// an image or video order are written by the text rule with the task type
// spelled IMAGE_GENERATION or VIDEO_GENERATION. Both vectors are wire's own,
// so the digest the Worker signs into its receipt is the one the chain froze.
func TestDiffusionGenerationParamsVectors(t *testing.T) {
	raw, err := wirevectors.File("task/anchor_diffusion_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name        string `json:"name"`
			PayloadUTF8 string `json:"payload_utf8"`
			DigestHex   string `json:"digest_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	want := map[string]uint32{"generation_params_image": 5, "generation_params_video": 7}
	seen := 0
	for _, v := range file.Vectors {
		taskType, ok := want[v.Name]
		if !ok {
			continue
		}
		seen++
		g, err := nodewire.ParseCanonicalGenerationParams([]byte(v.PayloadUTF8))
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if g.TaskType != taskType || !nodewire.IsDiffusionTaskType(g.TaskType) {
			t.Fatalf("%s: task type %d, want %d", v.Name, g.TaskType, taskType)
		}
		canonical, err := g.CanonicalJSON()
		if err != nil || !bytes.Equal(canonical, []byte(v.PayloadUTF8)) {
			t.Fatalf("%s: re-encoded %s, %v", v.Name, canonical, err)
		}
		digest, err := g.Digest()
		if err != nil || digest.String() != v.DigestHex {
			t.Fatalf("%s: digest %s, want %s (%v)", v.Name, digest, v.DigestHex, err)
		}
	}
	if seen != len(want) {
		t.Fatalf("found %d of %d generation params vectors", seen, len(want))
	}
	// The task types no profile serves stay refused; 9 is wire's reserved
	// AUDIO_GENERATION. SPEECH_TRANSCRIPTION (10) is an active ADR-0047 anchor-audited task type.
	for _, taskType := range []uint32{3, 4, 6, 9} {
		if nodewire.IsDiffusionTaskType(taskType) {
			t.Errorf("task type %d reported as diffusion", taskType)
		}
		g := nodewire.GenerationContext{ModelID: "cfbddb216a4a8690107ab361219c3be1731240c6648051f4d30e58471ad688fa", ProfileVersion: 1,
			TaskType: taskType, OutputBudgetBucket: 1, Params: nodewire.GenerationParamsV1{SchemaVersion: 1, MaxOutputTokens: 420,
				MaxOutputDuration: 4200, DecodingParams: nodewire.DecodingParamsV1{TopPPPM: 1000000, RepetitionPenaltyPPM: 1000000}}}
		if _, err := g.Digest(); err == nil {
			t.Errorf("task type %d has a generation params digest", taskType)
		}
	}
	if !nodewire.IsDiffusionTaskType(10) {
		t.Fatal("task type 10 (SPEECH_TRANSCRIPTION) must be reported as diffusion")
	}
	g10 := nodewire.GenerationContext{ModelID: "cfbddb216a4a8690107ab361219c3be1731240c6648051f4d30e58471ad688fa", ProfileVersion: 1,
		TaskType: 10, OutputBudgetBucket: 1, Params: nodewire.GenerationParamsV1{SchemaVersion: 1, MaxOutputTokens: 420,
			MaxOutputDuration: 4200, DecodingParams: nodewire.DecodingParamsV1{TopPPPM: 1000000, RepetitionPenaltyPPM: 1000000}}}
	raw10, err := g10.CanonicalJSON()
	if err != nil {
		t.Fatalf("SPEECH_TRANSCRIPTION CanonicalJSON: %v", err)
	}
	parsed10, err := nodewire.ParseCanonicalGenerationParams(raw10)
	if err != nil || parsed10.TaskType != 10 {
		t.Fatalf("SPEECH_TRANSCRIPTION roundtrip: got %d, err %v", parsed10.TaskType, err)
	}
}

// A diffusion receipt (section 4.4) carries exactly one commitment, the anchor
// root as WORKER_ANCHOR_OPENING. The preimage takes it; the text shapes are
// unchanged, and a single commitment of any other kind is still refused.
func TestInferReceiptPreimageAcceptsTheDiffusionShape(t *testing.T) {
	text := inferReceiptBase(t)
	textDigest, err := nodewire.InferReceiptSigningDigest(text)
	if err != nil {
		t.Fatalf("text receipt: %v", err)
	}
	item := func(kind nodewire.EvidenceKind) nodewire.EvidenceCommitmentV1 {
		return nodewire.EvidenceCommitmentV1{EvidenceKind: kind, EvidenceHashOrRoot: bytes.Repeat([]byte{7}, 32), EncodedSizeBytes: 4096}
	}
	diffusion := text
	diffusion.RequiredEvidenceCommitments = []nodewire.EvidenceCommitmentV1{item(nodewire.EvidenceKindWorkerAnchorOpening)}
	diffusion.OutputLeafCount = 1
	diffusionDigest, err := nodewire.InferReceiptSigningDigest(diffusion)
	if err != nil {
		t.Fatalf("diffusion receipt: %v", err)
	}
	if diffusionDigest == (codec.Hash{}) || diffusionDigest == textDigest {
		t.Fatalf("diffusion digest %s", diffusionDigest)
	}
	if err := nodewire.RequireDiffusionEvidenceCommitmentsV3(diffusion.RequiredEvidenceCommitments); err != nil {
		t.Fatal(err)
	}
	for name, items := range map[string][]nodewire.EvidenceCommitmentV1{
		"a single value commitment": {item(nodewire.EvidenceKindWorkerValueOpening)},
		"a single token commitment": {item(nodewire.EvidenceKindWorkerTokenOpening)},
		"the anchor twice":          {item(nodewire.EvidenceKindWorkerAnchorOpening), item(nodewire.EvidenceKindWorkerAnchorOpening)},
	} {
		broken := text
		broken.RequiredEvidenceCommitments = items
		if _, err := nodewire.InferReceiptSigningDigest(broken); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The text helper is unchanged: it still refuses the diffusion shape, so a
	// text Verifier never indexes a list it does not expect.
	if err := nodewire.RequireWorkerEvidenceCommitmentsV3(diffusion.RequiredEvidenceCommitments); err == nil {
		t.Error("the text evidence check accepted a diffusion receipt")
	}
}

// SPEECH_GENERATION (8) is a task type a diffusion profile declares (wire
// ANCHOR_SPEECH_GENERATION_V1 section 4): its generation params are written by
// the same canonical JSON rule, pinned here to wire's candidate vector.
func TestSpeechGenerationParamsVector(t *testing.T) {
	raw, err := wirevectors.CandidateFile("task/anchor_speech_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name        string `json:"name"`
			PayloadUTF8 string `json:"payload_utf8"`
			DigestHex   string `json:"digest_hex"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	if len(file.Vectors) != 1 || file.Vectors[0].Name != "generation_params_speech" {
		t.Fatalf("vectors = %+v", file.Vectors)
	}
	v := file.Vectors[0]
	g, err := nodewire.ParseCanonicalGenerationParams([]byte(v.PayloadUTF8))
	if err != nil {
		t.Fatal(err)
	}
	if g.TaskType != 8 || !nodewire.IsDiffusionTaskType(g.TaskType) {
		t.Fatalf("task type %d, want 8", g.TaskType)
	}
	canonical, err := g.CanonicalJSON()
	if err != nil || !bytes.Equal(canonical, []byte(v.PayloadUTF8)) {
		t.Fatalf("re-encoded %s, %v", canonical, err)
	}
	digest, err := g.Digest()
	if err != nil || digest.String() != v.DigestHex {
		t.Fatalf("digest %s, want %s (%v)", digest, v.DigestHex, err)
	}
}
