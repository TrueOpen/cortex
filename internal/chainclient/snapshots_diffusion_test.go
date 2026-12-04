package chainclient

import "testing"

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
