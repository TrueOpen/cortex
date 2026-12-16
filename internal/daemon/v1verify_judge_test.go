package daemon

import (
	"context"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/adminapi"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/diagnostics"
	"github.com/TrueOpen/cortex/internal/modelregistry"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type judgeKeeper struct {
	v1Keeper
	billingErr error
}

func (k judgeKeeper) TaskBillingAttestation(context.Context, []byte) (*taskv1.QueryTaskBillingAttestationResponse, error) {
	return nil, k.billingErr
}

// Round 2 N3 and N7: readiness fails while a configured profile cannot be
// judged, and no support intent is prepared for it.
func TestV1JudgeReadinessAndSupportGate(t *testing.T) {
	text, image := strings.Repeat("a", 64), strings.Repeat("b", 64)
	var tp, ip chainclient.CurrentModelProfileSnapshot
	tp.Profile.ModelID, tp.Profile.RuntimeClass, tp.Profile.TaskTypes = text, chainclient.RuntimeClassCausalLMPrefillLogprobs, []string{"TASK_TYPE_CHAT"}
	ip.Profile.ModelID, ip.Profile.RuntimeClass, ip.Profile.TaskTypes = image, chainclient.RuntimeClassSpeechTranscribeV1, []string{"TASK_TYPE_SPEECH_TRANSCRIPTION"}
	keeper := judgeKeeper{v1Keeper: v1Keeper{profiles: map[string]chainclient.CurrentModelProfileSnapshot{text: tp, image: ip}}, billingErr: chainclient.ErrNotFound}
	spec := func(string, uint32) bool { return true }
	ctx := context.Background()
	template := "{% for m in messages %}{{ m.content }}{% endfor %}"
	tmpl := func(context.Context, chainclient.CurrentModelProfileSnapshot) (string, error) { return template, nil }
	j := V1Judge{Keeper: keeper, Profiles: []config.ModelProfileRef{{ModelID: text, ProfileVersion: 1}}, Tokenizer: true, BillingSpec: spec, ChatTemplate: tmpl}
	if err := j.Readiness(ctx); err != nil {
		t.Fatalf("a judgeable text profile: %v", err)
	}
	if err := j.SupportGate(ctx, text); err != nil {
		t.Fatal(err)
	}
	noSpec := j
	noSpec.BillingSpec = nil
	if err := noSpec.Readiness(ctx); err == nil || !strings.Contains(err.Error(), "billing template spec") {
		t.Fatalf("billing_spec_dir is required for text (N7): %v", err)
	}
	noTok := j
	noTok.Tokenizer = false
	if err := noTok.Readiness(ctx); err == nil {
		t.Fatal("a model service that cannot tokenize fails readiness")
	}
	missing := j
	missing.Keeper = judgeKeeper{v1Keeper: keeper.v1Keeper, billingErr: chainclient.ErrBillingQueryMissing}
	if err := missing.Readiness(ctx); err == nil {
		t.Fatal("a chain without the billing query fails readiness")
	}
	// Round 5: a chat template that reads the clock, or one this node cannot
	// read, makes the text profile unjudgeable.
	clock := j
	clock.ChatTemplate = func(context.Context, chainclient.CurrentModelProfileSnapshot) (string, error) {
		return "Today Date: {{ strftime_now('%d %b %Y') }}", nil
	}
	if err := clock.Readiness(ctx); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("a clock-reading template: %v", err)
	}
	unread := j
	unread.ChatTemplate = nil
	if err := unread.Readiness(ctx); err == nil {
		t.Fatal("an unread template is not judgeable")
	}
	withImage := j
	withImage.Profiles = append(withImage.Profiles, config.ModelProfileRef{ModelID: image, ProfileVersion: 1})
	if err := withImage.Readiness(ctx); err == nil || !strings.Contains(err.Error(), "audio or image input") {
		t.Fatalf("an ASR profile is not judgeable: %v", err)
	}
	if err := withImage.SupportGate(ctx, image); err == nil {
		t.Fatal("no support intent for a profile this node cannot judge")
	}
	if err := withImage.SupportGate(ctx, strings.Repeat("c", 64)); err == nil {
		t.Fatal("no support intent for an unconfigured model")
	}

	rt := &Runtime{}
	rt.SetV1VerifyReadiness(withImage.Readiness)
	st := rt.checkV1VerifyReadiness(ctx)
	if st.Ready || st.Name != DependencyV1Verify || !strings.Contains(st.Error, "warning") {
		t.Fatalf("the runtime reports the V1 check: %+v", st)
	}
	// Round 3 R2: the V1 status is a warning; it never gates Ready().
	ready := diagnostics.DependencyStatus{Ready: true}
	r := WorkloadReadiness{ServiceAddress: "trueopen1svc", DependenciesReady: true, Identity: ready, ModelSupport: ready, ChainSync: ready, V1Verify: st}
	if !r.Ready() {
		t.Fatal("an unjudgeable profile must not stop the workload")
	}
	found := false
	for _, d := range r.DependencyStatuses() {
		found = found || d.Name == DependencyV1Verify
	}
	if !found {
		t.Fatal("the V1 status is reported")
	}
	if err := j.Model(ctx, text); err != nil || withImage.Model(ctx, image) == nil {
		t.Fatal("Model answers per model")
	}

	svc := adminapi.New(adminapi.ServiceConfig{ModelRegistry: &modelregistry.Registry{}, SupportGate: withImage.SupportGate})
	if _, err := svc.ModelSupport(ctx, modelregistry.SupportRequest{ModelID: image, Supported: true}); err == nil || !strings.Contains(err.Error(), "v1_verify") {
		t.Fatalf("the admin support intent passes the gate: %v", err)
	}

	// F-3 / H-2: diffusion profile registration_hash must match pinned local registry entry.
	diffID := strings.Repeat("d", 64)
	var dp chainclient.CurrentModelProfileSnapshot
	dp.Profile.ModelID, dp.Profile.RuntimeClass, dp.Profile.TaskTypes = diffID, chainclient.RuntimeClassDiffusionStepSample, []string{"TASK_TYPE_IMAGE_GENERATION"}
	dp.Profile.VerificationProfile.EvidenceSchema.RequiredInferEvidence = []chainclient.CurrentInferEvidenceRequirementSnapshot{{
		EvidenceKind:     5,
		RegistrationHash: strings.Repeat("e1", 32),
	}}
	diffKeeper := judgeKeeper{v1Keeper: v1Keeper{profiles: map[string]chainclient.CurrentModelProfileSnapshot{diffID: dp}}, billingErr: chainclient.ErrNotFound}
	diffJudge := V1Judge{
		Keeper:           diffKeeper,
		Profiles:         []config.ModelProfileRef{{ModelID: diffID, ProfileVersion: 1}},
		StepRegistration: func(reg string) bool { return reg == "0x"+strings.Repeat("f2", 32) },
	}
	if err := diffJudge.Readiness(ctx); err == nil || !strings.Contains(err.Error(), "registration_hash") {
		t.Fatalf("expected mismatched diffusion registration_hash to fail V1Judge readiness, got %v", err)
	}
	diffJudge.StepRegistration = func(reg string) bool { return strings.TrimPrefix(reg, "0x") == strings.Repeat("e1", 32) }
	if err := diffJudge.Readiness(ctx); err != nil {
		t.Fatalf("expected matching diffusion registration_hash to pass V1Judge readiness, got %v", err)
	}
}
