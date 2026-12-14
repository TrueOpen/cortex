package v1verify

import (
	"errors"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
)

// Round 2 N3: the profiles this node cannot judge.
func TestJudgeable(t *testing.T) {
	full := Ability{StepSeed: true, OrderWorkUnits: true, Tokenizer: true, BillingSpec: true, BillingQuery: true, TemplateChecked: true}
	text := chainclient.CurrentProfileSnapshot{ModelID: "m", RuntimeClass: chainclient.RuntimeClassCausalLMPrefillLogprobs, TaskTypes: []string{"TASK_TYPE_CHAT"}}
	image := chainclient.CurrentProfileSnapshot{ModelID: "m", RuntimeClass: chainclient.RuntimeClassDiffusionStepSample, TaskTypes: []string{"TASK_TYPE_IMAGE_GENERATION"}}
	speech := chainclient.CurrentProfileSnapshot{ModelID: "m", RuntimeClass: chainclient.RuntimeClassDiffusionStepSample, TaskTypes: []string{"TASK_TYPE_SPEECH_GENERATION"}}
	codebookSpeech := chainclient.CurrentProfileSnapshot{ModelID: "m", RuntimeClass: chainclient.RuntimeClassCausalLMPrefillLogprobs, TaskTypes: []string{"TASK_TYPE_SPEECH_GENERATION"}}
	asr := chainclient.CurrentProfileSnapshot{ModelID: "m", RuntimeClass: chainclient.RuntimeClassSpeechTranscribeV1, TaskTypes: []string{"TASK_TYPE_SPEECH_TRANSCRIPTION"}}
	vlm := chainclient.CurrentProfileSnapshot{ModelID: "m", RuntimeClass: chainclient.RuntimeClassCausalLMPrefillLogprobs, TaskTypes: []string{"TASK_TYPE_CHAT", "TASK_TYPE_MULTIMODAL"}}
	without := func(fn func(*Ability)) Ability { a := full; fn(&a); return a }
	for _, c := range []struct {
		name string
		p    chainclient.CurrentProfileSnapshot
		a    Ability
		ok   bool
	}{
		{"text, everything held", text, full, true},
		{"text without a tokenizer", text, without(func(a *Ability) { a.Tokenizer = false }), false},
		{"text without a billing spec (N7)", text, without(func(a *Ability) { a.BillingSpec = false }), false},
		{"text without the billing query", text, without(func(a *Ability) { a.BillingQuery = false }), false},
		{"text whose chat template was not read", text, without(func(a *Ability) { a.TemplateChecked = false }), false},
		{"text whose chat template reads the clock", text, without(func(a *Ability) { a.TemplateReadsClock = true }), false},
		{"image with step_seed", image, full, true},
		{"image without step_seed", image, without(func(a *Ability) { a.StepSeed = false }), false},
		{"speech without W", speech, without(func(a *Ability) { a.OrderWorkUnits = false }), false},
		{"codebook speech without W", codebookSpeech, without(func(a *Ability) { a.OrderWorkUnits = false }), false},
		{"ASR", asr, full, false},
		{"image-input chat", vlm, full, false},
	} {
		err := Judgeable(c.p, c.a)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, ErrNotJudgeable)) {
			t.Fatalf("%s: %v", c.name, err)
		}
	}
	if !StepSeedServed() {
		t.Fatal("the CHAINFIX1 bindings carry step_seed")
	}
}
