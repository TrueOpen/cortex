package chainclient

import (
	"bytes"
	"strings"
	"testing"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// A diffusion profile registers required_top_k and compared_top_k as zero,
// because it has no token metrics. Reading it through the text rule refused
// every image and video profile as incomplete, which would have kept this node
// from ever taking one.
func TestDiffusionProfileNeedsNoTokenMetrics(t *testing.T) {
	base := func() CurrentProfileSnapshot {
		s := CurrentProfileSnapshot{
			RuntimeClass:   RuntimeClassDiffusionStepSample,
			TaskTypes:      []string{"IMAGE_GENERATION"},
			GenerationType: "SAMPLED", ResourceTier: 1,
			MinStake:                  NewUint64String(1),
			ChallengeOpenWindowBlocks: NewUint64String(1),
		}
		return s
	}
	if !base().IsDiffusion() {
		t.Fatal("a DIFFUSION_STEP_SAMPLE_V1 profile is not reported as one")
	}
	if err := validateExecutionProjection(base()); err != nil {
		t.Fatalf("a diffusion profile with no token metrics was refused: %v", err)
	}
	// Token metrics on a diffusion profile are not a profile this node admits.
	withTopK := base()
	withTopK.RequiredTopK = 5
	if err := validateExecutionProjection(withTopK); err == nil {
		t.Error("a diffusion profile carrying required_top_k was accepted")
	}
	withCompared := base()
	withCompared.VerificationProfile.Metrics.ComparedTopK = 5
	if err := validateExecutionProjection(withCompared); err == nil {
		t.Error("a diffusion profile carrying compared_top_k was accepted")
	}
	// The text rule is unchanged: it still requires the two to agree.
	text := base()
	text.RuntimeClass = RuntimeClassCausalLMPrefillLogprobs
	if err := validateExecutionProjection(text); err == nil {
		t.Error("a text profile without token metrics was accepted")
	}
	text.RequiredTopK, text.VerificationProfile.Metrics.ComparedTopK = 5, 5
	if err := validateExecutionProjection(text); err != nil {
		t.Errorf("a well formed text profile was refused: %v", err)
	}
}

// The registration_hash of a diffusion profile's single requirement pins the
// step checker registry entry; the Worker reads it from the locked profile.
func TestDiffusionRegistrationHashIsRead(t *testing.T) {
	profile := &hubv1.ProfileState{
		RuntimeClass: RuntimeClassDiffusionStepSample,
		VerificationProfile: &sharedv1.VerificationProfile{EvidenceSchema: &sharedv1.EvidenceSchemaV1{SchemaVersion: 1,
			RequiredInferEvidence: []*sharedv1.InferEvidenceRequirementV1{{
				EvidenceKind: sharedv1.EvidenceKind(5), CommitmentSchemaVersion: 3, MaxEncodedSizeBytes: 1 << 30,
				RegistrationHash: bytes.Repeat([]byte{0xab}, 32),
			}}}},
	}
	snapshot := currentProfileSnapshotFromWire(profile)
	if got := snapshot.DiffusionRegistrationHash(); got != strings.Repeat("ab", 32) {
		t.Fatalf("registration hash = %q", got)
	}
	snapshot.RuntimeClass = RuntimeClassCausalLMPrefillLogprobs
	if got := snapshot.DiffusionRegistrationHash(); got != "" {
		t.Fatalf("a text profile reported registration hash %q", got)
	}
}
