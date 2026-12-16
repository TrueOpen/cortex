package v1verify

import (
	"errors"
	"fmt"
	"slices"

	"github.com/TrueOpen/cortex/internal/chainclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// Ability is what this node and the chain it reads let it judge (package C
// round 2, N3). A V1 Verifier that holds a seat it cannot judge is a missed
// vote, and a whole class of tasks nobody can judge is a class a Worker can
// cheat on unseen; so a profile this node cannot judge must not be declared
// for verification, and the node's readiness fails while one is configured.
type Ability struct {
	// StepSeed: the chain's panel carries step_seed (StepSeedServed).
	StepSeed bool
	// OrderWorkUnits: this node can read an order's W (speech).
	OrderWorkUnits bool
	// Tokenizer: the model service tokenizes order input.
	Tokenizer bool
	// BillingSpec: this node holds the profile's billing template spec
	// (v1_verify.billing_spec_dir).
	BillingSpec bool
	// BillingQuery: the chain serves the task billing attestation, or
	// declares the billing check off.
	BillingQuery bool
	// TemplateChecked: this node read the profile's chat template;
	// TemplateReadsClock: it reads the clock (dispatch.ChatTemplateTimeDependent),
	// so the same order input renders differently by date and every task of
	// the profile would end on a digest clue (CHAINFIX1 J is not on chain:
	// package C round 5).
	TemplateChecked    bool
	TemplateReadsClock bool
	// StepRegistrationChecked and StepRegistrationHeld verify that a step-sampled
	// profile's on-chain registration_hash matches "0x" + recomputed_local_entry_model_id
	// in this node's pinned step checker registry (F-3 / H-2).
	StepRegistrationChecked bool
	StepRegistrationHeld    bool
}

// ErrNotJudgeable is a profile this node cannot judge in V1.
var ErrNotJudgeable = errors.New("this node cannot judge the profile's V1 audits")

// StepSeedServed reports whether the chain bindings carry the panel's
// step_seed (V1PanelAssignmentState field "step_seed").
func StepSeedServed() bool {
	fd := (&taskv1.V1PanelAssignmentState{}).ProtoReflect().Descriptor().Fields().ByName("step_seed")
	return fd != nil
}

// Judgeable reports whether this node can judge V1 audits of the profile:
//   - a profile that accepts audio or image input (ASR, multimodal) cannot
//     be teacher-forced by this node's model service;
//   - a speech or audio generation profile needs the order's W;
//   - a step-sampled profile (diffusion, ivc4) needs the panel's step_seed;
//   - a teacher-forced text profile needs the tokenizer, the billing
//     template spec and the chain's billing attestation query.
func Judgeable(p chainclient.CurrentProfileSnapshot, a Ability) error {
	fail := func(why string) error {
		return fmt.Errorf("%w: model %s profile %v: %s", ErrNotJudgeable, p.ModelID, p.ProfileVersion, why)
	}
	has := func(name string) bool { return slices.Contains(p.TaskTypes, name) }
	switch {
	case p.RuntimeClass == chainclient.RuntimeClassSpeechTranscribeV1 || has("TASK_TYPE_SPEECH_TRANSCRIPTION") || has("TASK_TYPE_MULTIMODAL"):
		return fail("it accepts audio or image input, which this node's teacher forcing cannot feed the model")
	case (has("TASK_TYPE_SPEECH_GENERATION") || has("TASK_TYPE_AUDIO_GENERATION")) && !a.OrderWorkUnits:
		return fail("a speech task's W is not served by the chain")
	case p.RuntimeClass == chainclient.RuntimeClassDiffusionStepSample || p.RuntimeClass == chainclient.RuntimeClassIVC4:
		if !a.StepSeed {
			return fail("the chain does not record the panel's step_seed")
		}
		if a.StepRegistrationChecked && !a.StepRegistrationHeld {
			return fail("its on-chain registration_hash does not match any entry in this node's pinned step checker registry")
		}
		return nil
	case p.RuntimeClass == chainclient.RuntimeClassCausalLMPrefillLogprobs:
		switch {
		case !a.Tokenizer:
			return fail("the model service cannot tokenize order input")
		case !a.BillingSpec:
			return fail("no billing template spec for it in v1_verify.billing_spec_dir")
		case !a.BillingQuery:
			return fail("the chain serves no billing attestation query and does not declare the billing check off")
		case !a.TemplateChecked:
			return fail("its chat template could not be read, so whether it reads the clock is unchecked")
		case a.TemplateReadsClock:
			return fail("its chat template reads the clock (strftime_now): the same input renders differently by date")
		}
		return nil
	}
	return fail("runtime class " + p.RuntimeClass + " has no V1 recompute")
}
