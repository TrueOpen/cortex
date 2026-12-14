package v1verify

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/TrueOpen/wire/auditmaterial"
	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/wirevectors"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// fakeTokenizer tokenizes one byte per id and decodes ids through vocab.
type fakeTokenizer struct {
	ids   []uint32
	vocab map[uint32]string
}

func (f fakeTokenizer) TokenizeOrderInput(context.Context, string, string, []byte) ([]uint32, error) {
	return f.ids, nil
}

func (f fakeTokenizer) DetokenizeIDs(_ context.Context, _, _ string, ids []uint32) ([]byte, error) {
	var b bytes.Buffer
	for _, id := range ids {
		b.WriteString(f.vocab[id])
	}
	return b.Bytes(), nil
}

var _ modelservice.OrderInputTokenizer = fakeTokenizer{}

func billingInput(inputIDs []uint32, generated, receiptCount int) TextBillingInput {
	gen := make([]uint32, generated)
	return TextBillingInput{ChainID: testChain, ModelID: strings.Repeat("ab", 32), ProfileVersion: 1,
		Facts:    Facts{Receipt: &taskv1.InferReceiptState{GeneratedTokenCount: uint64(receiptCount)}},
		Input:    []byte("hello"),
		InputIDs: inputIDs, GeneratedIDs: gen}
}

// Round 1 问题 7 (C6 §3.2): the input token ids are bound to input.bin and
// the billed counts are checked.
func TestTextBillingInputBindingAndCounts(t *testing.T) {
	vocab := map[uint32]string{1: "he", 2: "llo", 3: "h", 4: "e", 5: "l", 6: "o", 7: "bye"}
	tok := fakeTokenizer{ids: []uint32{1, 2}, vocab: vocab}
	b := TextBilling{Tokenizer: tok}
	ctx := context.Background()
	const pass, mismatch, refer = dispatch.BillingCheckVerdictPassed, dispatch.BillingCheckVerdictMismatch, dispatch.BillingCheckVerdictDigestClueReferArb
	check := func(name string, in TextBillingInput, billing TextBilling, want uint32) {
		t.Helper()
		res, err := billing.Check(ctx, in)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		v, err := res.Verdict(in.Facts)
		if err != nil {
			t.Fatalf("%s: verdict: %v", name, err)
		}
		if v != want {
			t.Fatalf("%s: verdict %d (%s), want %d", name, v, res.Reason, want)
		}
	}
	check("same ids", billingInput([]uint32{1, 2}, 4, 4), b, pass)
	check("same text, other split within 2", billingInput([]uint32{3, 4, 5, 5, 6}, 4, 4), TextBilling{Tokenizer: fakeTokenizer{ids: []uint32{1, 2, 6}, vocab: map[uint32]string{
		1: "he", 2: "ll", 6: "o", 3: "h", 4: "e", 5: "l"}}}, pass)
	// A rendering that differs from the Worker's ids is InputDisagrees, which
	// TextComputer reports as invalid evidence (round 5 ruling 1); the
	// verdict mapping itself does not use it.
	check("same text, split differs by 3", billingInput([]uint32{3, 4, 5, 5, 6}, 4, 4), b, pass)
	check("another prompt", billingInput([]uint32{7}, 4, 4), b, pass)
	for _, ids := range [][]uint32{{3, 4, 5, 5, 6}, {7}} {
		if res, _ := b.Check(ctx, billingInput(ids, 4, 4)); !res.InputDisagrees {
			t.Fatalf("%v: the rendering disagrees (TextComputer reports it, round 5 ruling 1)", ids)
		}
	}
	check("fewer generated tokens than billed", billingInput([]uint32{1, 2}, 3, 4), b, mismatch)
	over := b
	over.BilledInputTokens = func(context.Context, [32]byte) (uint64, bool, error) { return 5, true, nil }
	check("billed input above the recount + 2", billingInput([]uint32{1, 2}, 4, 4), over, mismatch)
	check("billed input above a recount that already differs", billingInput([]uint32{7}, 4, 4), over, pass)
	_ = refer
	within := b
	within.BilledInputTokens = func(context.Context, [32]byte) (uint64, bool, error) { return 4, true, nil }
	check("billed input within the recount + 2", billingInput([]uint32{1, 2}, 4, 4), within, pass)
	if _, err := (TextBilling{}).Check(ctx, billingInput([]uint32{1, 2}, 4, 4)); !errors.Is(err, ErrNoTokenizer) {
		t.Fatalf("no tokenizer is this node's failure: %v", err)
	}
}

// The input token tolerance, against the wire vectors.
func TestTextBillingInputToleranceMatchesTheWireVectors(t *testing.T) {
	raw, err := wirevectors.V1PCFile("task/v1_verifier_billing_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		InputTokens []struct {
			Miner    uint64 `json:"miner_reported_input_tokens"`
			Verifier uint64 `json:"verifier_input_tokens"`
			Within   bool   `json:"within"`
		} `json:"input_tokens"`
		BillingCheck []struct {
			Name           string `json:"name"`
			Class          uint32 `json:"billing_anomaly_class"`
			OnChain        string `json:"on_chain_attested_digest_hex"`
			SelfConsistent bool   `json:"material_self_consistent"`
			Recomputed     string `json:"recomputed_attested_digest_hex"`
			Verdict        uint32 `json:"verdict"`
			Error          bool   `json:"error"`
		} `json:"billing_check"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.InputTokens) == 0 || len(file.BillingCheck) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	for _, v := range file.InputTokens {
		if v.Verifier > 64 {
			continue // keeps the fake tokenizer small
		}
		ids := make([]uint32, v.Verifier)
		b := TextBilling{Tokenizer: fakeTokenizer{ids: ids, vocab: map[uint32]string{}},
			BilledInputTokens: func(context.Context, [32]byte) (uint64, bool, error) { return v.Miner, true, nil }}
		res, err := b.Check(context.Background(), billingInput(ids, 1, 1))
		if err != nil || res.SelfConsistent != v.Within {
			t.Fatalf("input tokens %d billed, %d recounted: consistent %v, vector %v (%v)", v.Miner, v.Verifier, res.SelfConsistent, v.Within, err)
		}
	}
	// The verdict mapping agrees with the shared rule wherever the shared
	// rule answers; this node never turns a disagreement it alone found into
	// a PASS or a MISMATCH.
	for _, v := range file.BillingCheck {
		if v.Error {
			continue
		}
		onChain, _ := hex.DecodeString(v.OnChain)
		recomputed, _ := hex.DecodeString(v.Recomputed)
		res := TextBillingResult{SelfConsistent: v.SelfConsistent}
		if v.Class == dispatch.BillingAnomalySuspectedMismatch && len(recomputed) > 0 {
			res.ContentDisagrees, res.RecomputedDigest = true, recomputed
		}
		f := Facts{Billing: &taskv1.QueryTaskBillingAttestationResponse{BillingAnomalyClass: taskv1.BillingAnomalyClassV1(v.Class), AttestedBillingDigest: onChain}}
		got, err := res.Verdict(f)
		if err != nil || got != v.Verdict {
			t.Fatalf("%s: verdict %d (%v), vector %d", v.Name, got, err, v.Verdict)
		}
	}
}

// The generated tokens against the delivered text, with a billing template
// spec: a disagreement found only here goes to the reference group.
func TestTextBillingContentDisagreementIsReferred(t *testing.T) {
	spec := &dispatch.BillingTemplateSpecV1{VocabRawBytes: [][]byte{[]byte("a"), []byte("b")}, StopTokenIDs: map[uint32]bool{}}
	tok := fakeTokenizer{ids: []uint32{1, 2}, vocab: map[uint32]string{1: "he", 2: "llo"}}
	b := TextBilling{Tokenizer: tok, Spec: func(string, uint32) (*dispatch.BillingTemplateSpecV1, bool) { return spec, true }}
	in := billingInput([]uint32{1, 2}, 120, 120) // 120 x "a" decoded
	in.Output = []byte("a")                      // one byte delivered
	res, err := b.Check(context.Background(), in)
	if err != nil || !res.SelfConsistent || !res.ContentDisagrees || len(res.RecomputedDigest) != 32 {
		t.Fatalf("content disagreement: %+v %v", res, err)
	}
	if v, _ := res.Verdict(in.Facts); v != dispatch.BillingCheckVerdictPassed || res.DigestClue(in.Facts) != DigestClueNone {
		t.Fatalf("found by this node alone, on a task the Builder did not suspect: verdict %d, want 1 (no clue)", v)
	}
	in.Facts.Billing = &taskv1.QueryTaskBillingAttestationResponse{
		BillingAnomalyClass: taskv1.BillingAnomalyClassV1_BILLING_ANOMALY_CLASS_V1_SUSPECTED_MISMATCH, AttestedBillingDigest: res.RecomputedDigest}
	if v, _ := res.Verdict(in.Facts); v != dispatch.BillingCheckVerdictPassed || res.DigestClue(in.Facts) != DigestClueRefuted {
		t.Fatalf("the Task Builder's digest recomputed: verdict %d, want 1 and the clue refuted", v)
	}
	in.Output = bytes.Repeat([]byte("a"), 120)
	honest, err := b.Check(context.Background(), in)
	if err != nil || honest.ContentDisagrees {
		t.Fatalf("honest content: %+v %v", honest, err)
	}
	if v, _ := honest.Verdict(in.Facts); v != dispatch.BillingCheckVerdictDigestClueReferArb || honest.DigestClue(in.Facts) != DigestClueConfirmed {
		t.Fatalf("a suspicion this node does not share is a clue (and a reference confirms it): %d", v)
	}
}

// Round 1 问题 3: the panel's judge mode routes, never the task type.
func TestRouterFollowsTheJudgeMode(t *testing.T) {
	text, step := &fakeComputer{}, &fakeComputer{}
	r := Router{Text: text, Step: step}
	stepped := &taskv1.V1AuditMaterialViewV1{Panel: &taskv1.V1PanelAssignmentState{Judge: &taskv1.V1JudgeSnapshotV1{
		StepPassMaxFp_1E6: []uint32{1}, StepHardRejectMinFp_1E6: []uint32{2}}}}
	logprob := &taskv1.V1AuditMaterialViewV1{Panel: &taskv1.V1PanelAssignmentState{Judge: &taskv1.V1JudgeSnapshotV1{Configured: true}}}
	for _, c := range []struct {
		taskType sharedv1.TaskType
		view     *taskv1.V1AuditMaterialViewV1
		wantStep bool
	}{
		{sharedv1.TaskType_TASK_TYPE_IMAGE_GENERATION, stepped, true},
		{sharedv1.TaskType_TASK_TYPE_SPEECH_GENERATION, logprob, false}, // a discrete-codebook speech profile
		{sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION, logprob, false},
		{sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, logprob, false},
	} {
		text.calls, step.calls = 0, 0
		_, _ = r.Compute(context.Background(), ComputeInput{View: c.view, Facts: Facts{TaskType: c.taskType}})
		if (step.calls == 1) != c.wantStep || (text.calls == 1) == c.wantStep {
			t.Fatalf("%s: step=%d text=%d", c.taskType, step.calls, text.calls)
		}
	}
}

// Round 1 问题 3: an ASR or image-input task is refused by the teacher-forcing
// computer as this node's own failure (never a report, never a vote).
func TestTextComputerRefusesMediaInput(t *testing.T) {
	c := TextComputer{Model: noModel{}, Profiles: stepProfiles{}}
	in := func(taskType sharedv1.TaskType, input string) ComputeInput {
		return ComputeInput{ChainID: testChain, Facts: Facts{TaskType: taskType, AcceptedTaskHash: bytes.Repeat([]byte{1}, 32),
			ModelID: bytes.Repeat([]byte{2}, 32), ProfileVersion: 1, Receipt: &taskv1.InferReceiptState{}},
			Bundle: auditmaterial.Bundle{Files: []auditmaterial.File{{Name: "input.bin", Data: []byte(input)}}}}
	}
	for _, x := range []ComputeInput{
		in(sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION, `{"messages":[]}`),
		in(sharedv1.TaskType_TASK_TYPE_TEXT_GENERATION, `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"x"}}]}]}`),
	} {
		_, err := c.Compute(context.Background(), x)
		if !errors.Is(err, ErrMediaInputUnsupported) || errors.Is(err, ErrWorkerEvidenceInvalid) {
			t.Fatalf("media input: %v", err)
		}
	}
	if HasMediaInput([]byte(`{"messages":[{"role":"user","content":"describe image_url please"}]}`)) {
		t.Fatal("the word in plain text is not a content part")
	}
}

type noModel struct{}

func (noModel) Verify(context.Context, modelservice.VerifyRequest) (modelservice.VerifyResponse, error) {
	return modelservice.VerifyResponse{}, errors.New("not reached")
}

// Round 2 N4: real chat templates (Qwen3, Llama 3.1, Llama 3.2) rendered on
// two dates. The Worker rendered on the first date, this node on the second:
// a template that reads the clock renders differently, which never convicts
// (PASSED with the disagreement noted; such a profile is not judgeable, see
// TestJudgeable); the others match.
func TestTextBillingRealTemplateRenders(t *testing.T) {
	raw, err := wirevectors.V1PCFile("task/v1_chat_template_render_v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Vectors []struct {
			Name          string   `json:"name"`
			Rendered      []string `json:"rendered"`
			TimeDependent bool     `json:"time_dependent"`
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &file); err != nil || len(file.Vectors) < 3 {
		t.Fatalf("vectors: %v", err)
	}
	bytesIDs := func(s string) []uint32 {
		ids := make([]uint32, len(s))
		for i := 0; i < len(s); i++ {
			ids[i] = uint32(s[i])
		}
		return ids
	}
	vocab := map[uint32]string{}
	for i := 0; i < 256; i++ {
		vocab[uint32(i)] = string([]byte{byte(i)})
	}
	for _, v := range file.Vectors {
		worker, mine := bytesIDs(v.Rendered[0]), bytesIDs(v.Rendered[1])
		b := TextBilling{Tokenizer: fakeTokenizer{ids: mine, vocab: vocab}}
		in := billingInput(worker, 4, 4)
		res, err := b.Check(context.Background(), in)
		if err != nil {
			t.Fatal(err)
		}
		got, _ := res.Verdict(in.Facts)
		if got != dispatch.BillingCheckVerdictPassed || res.InputDisagrees != v.TimeDependent {
			t.Fatalf("%s: verdict %d, input disagrees %v (%s)", v.Name, got, res.InputDisagrees, res.Reason)
		}
	}
}

// Round 5 ruling 1: input ids that are not this node's rendering of
// input.bin are reported as invalid evidence (never PASSED): the logprob
// recompute on the Worker's own input ids cannot see a substituted prompt.
func TestInputNotRenderedIsInvalidEvidence(t *testing.T) {
	vocab := map[uint32]string{1: "he", 2: "llo", 7: "bye"}
	c := TextComputer{Billing: TextBilling{Tokenizer: fakeTokenizer{ids: []uint32{1, 2}, vocab: vocab}}}
	in := ComputeInput{ChainID: testChain}
	f := Facts{Receipt: &taskv1.InferReceiptState{GeneratedTokenCount: 4}}
	gen := make([]uint32, 4)
	_, err := c.billingCheck(context.Background(), in, f, strings.Repeat("ab", 32), []byte("hello"), TextEvidence{InputTokenIDs: []uint32{7}, GeneratedTokenIDs: gen}, 0)
	if !errors.Is(err, ErrInputNotRendered) || !errors.Is(err, ErrWorkerEvidenceInvalid) || errors.Is(err, ErrWorkerEvidenceForged) {
		t.Fatalf("a substituted prompt: %v", err)
	}
	res, err := c.billingCheck(context.Background(), in, f, strings.Repeat("ab", 32), []byte("hello"), TextEvidence{InputTokenIDs: []uint32{1, 2}, GeneratedTokenIDs: gen}, 0)
	if err != nil || res.InputDisagrees {
		t.Fatalf("the order's own prompt: %+v %v", res, err)
	}
}
