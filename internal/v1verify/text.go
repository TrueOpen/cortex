package v1verify

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/metric"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// ModelVerifier is the teacher-forcing model service (internal/modelservice).
type ModelVerifier interface {
	Verify(ctx context.Context, req modelservice.VerifyRequest) (modelservice.VerifyResponse, error)
}

// ProfileReader reads the task's locked model profile from the chain.
type ProfileReader interface {
	CurrentModelProfile(ctx context.Context, modelID, profileVersion string) (chainclient.CurrentModelProfileSnapshot, error)
}

// TextComputer recomputes a text task's sample from a checked bundle with the
// existing teacher-forcing pipeline: this node's own prefill over the Worker's
// committed token ids (internal/modelservice), compared position by position
// with the Worker's committed values (internal/metric). The token ids are the
// output (never output.bin). The billed quantity is the generated token count
// the evidence holds.
type TextComputer struct {
	Model          ModelVerifier
	Profiles       ProfileReader
	ModelServiceID string
	// Billing is the C6 §3.2 billing check (input binding and count,
	// generated count, special/stop tokens and delivered text).
	Billing TextBilling
}

// ErrInputNotRendered: this node's rendering of input.bin, with the profile's
// pinned chat template (a clock-reading one is not judgeable), is not the
// Worker's committed input ids -- the Worker ran another prompt than the
// order's, which the logprob recompute on the Worker's own input ids cannot
// see (package C round 5 ruling 1). A seat reports it WORKER_EVIDENCE_INVALID;
// the reference group re-renders and concludes HARD_REJECT on the same
// finding.
var ErrInputNotRendered = fmt.Errorf("%w: the Worker's input ids are not input.bin as rendered by the profile's chat template", ErrWorkerEvidenceInvalid)

// billingCheck runs the text billing check and refuses a material whose
// input ids are not input.bin.
func (c TextComputer) billingCheck(ctx context.Context, in ComputeInput, f Facts, modelHex string, input []byte, ev TextEvidence, maxOutput uint64) (TextBillingResult, error) {
	output, _ := in.Bundle.Get("output.bin")
	billing, err := c.Billing.Check(ctx, TextBillingInput{ChainID: in.ChainID, TaskID: in.TaskID, ModelID: modelHex,
		ProfileVersion: f.ProfileVersion, Facts: f, Input: input, Output: output, InputIDs: ev.InputTokenIDs,
		GeneratedIDs: ev.GeneratedTokenIDs, MaxOutputTks: maxOutput})
	if err != nil {
		return TextBillingResult{}, fmt.Errorf("billing check: %w", err)
	}
	if billing.InputDisagrees {
		return TextBillingResult{}, fmt.Errorf("%w (%s)", ErrInputNotRendered, billing.Reason)
	}
	return billing, nil
}

// ErrMediaInputUnsupported: the task's input carries audio or images, which
// this node's teacher forcing cannot feed the model (it takes token ids
// only). Recomputing it on the ids alone would score an honest Worker as a
// cheat, so the task is this node's failure to compute, never a report or a
// vote. No ASR or multimodal-input profile takes V1 audits until the model
// service teacher-forces media input.
var ErrMediaInputUnsupported = errors.New("teacher forcing of an audio or image input is not supported by this node's model service")

// mediaInputMarkers are the OpenAI chat content part types that carry media.
var mediaInputMarkers = [][]byte{[]byte(`"image_url"`), []byte(`"input_audio"`), []byte(`"audio_url"`), []byte(`"video_url"`),
	[]byte(`"input_image"`), []byte(`"input_file"`)}

// HasMediaInput reports whether a chat order input names media content parts.
func HasMediaInput(input []byte) bool {
	for _, m := range mediaInputMarkers {
		if bytes.Contains(input, m) {
			return true
		}
	}
	return false
}

// Compute implements Computer for text tasks; a step-sampled task is handed
// to Step when it is set.
func (c TextComputer) Compute(ctx context.Context, in ComputeInput) (Sample, error) {
	if c.Model == nil || c.Profiles == nil {
		return Sample{}, fmt.Errorf("the text recompute needs the model service and the profile reader")
	}
	f := in.Facts
	r := f.Receipt
	if r == nil || len(f.AcceptedTaskHash) != 32 || len(f.ModelID) != 32 || f.ProfileVersion == 0 {
		return Sample{}, fmt.Errorf("the chain facts of the task are incomplete")
	}
	input, _ := in.Bundle.Get("input.bin")
	if f.TaskType == sharedv1.TaskType_TASK_TYPE_SPEECH_TRANSCRIPTION || HasMediaInput(input) {
		return Sample{}, fmt.Errorf("task type %s: %w", f.TaskType, ErrMediaInputUnsupported)
	}
	modelHex := hex.EncodeToString(f.ModelID)
	version := strconv.FormatUint(uint64(f.ProfileVersion), 10)
	profile, err := c.Profiles.CurrentModelProfile(ctx, modelHex, version)
	if err != nil {
		return Sample{}, fmt.Errorf("locked profile: %w", err)
	}
	var taskHash, gpDigest codec.Hash
	copy(taskHash[:], f.AcceptedTaskHash)
	copy(gpDigest[:], r.GetGenerationParamsDigest())
	binding, err := metric.BindTask(in.ChainID, codec.Hash(in.TaskID), taskHash, nodewire.V1PanelVerifyRound, profile.Profile, gpDigest)
	if err != nil {
		return Sample{}, fmt.Errorf("metric binding: %w", err)
	}
	ev, err := ReadTextEvidence(in.Bundle)
	if err != nil {
		return Sample{}, err
	}
	generation, err := nodewire.ParseCanonicalGenerationParams(ev.GenerationParams)
	if err != nil {
		return Sample{}, fmt.Errorf("%w: generation_params: %v", ErrWorkerEvidenceInvalid, err)
	}
	if err := modelservice.ValidateGenerationContext(&generation, gpDigest[:], modelHex, version); err != nil {
		return Sample{}, fmt.Errorf("%w: generation_params: %v", ErrWorkerEvidenceInvalid, err)
	}
	// The Worker's committed values, framed under the locked profile's
	// required_top_k: values framed under another K contradict the profile.
	workerLeaves, err := nodewire.DecodeWorkerValues(nodewire.WorkerValueBindingV1{ChainID: in.ChainID, TaskID: in.TaskID[:],
		AcceptedTaskHash: f.AcceptedTaskHash, WorkerOperatorAddress: r.GetWinnerWorker(), RequiredTopK: binding.RequiredTopK}, ev.WorkerValuesRaw)
	if err != nil {
		return Sample{}, fmt.Errorf("%w: worker_values under the profile's required_top_k %d: %v", ErrWorkerEvidenceInvalid, binding.RequiredTopK, err)
	}
	// Both artifacts already recomputed to the receipt's signed
	// WORKER_TOKEN_OPENING and WORKER_VALUE_OPENING commitments: a disagreement
	// between them is the Worker's two signed commitments contradicting each
	// other, provable to anyone (forged evidence).
	if len(workerLeaves) != len(ev.GeneratedTokenIDs) {
		return Sample{}, fmt.Errorf("%w: %d Worker values for %d generated tokens", ErrWorkerEvidenceForged, len(workerLeaves), len(ev.GeneratedTokenIDs))
	}
	for i := range workerLeaves {
		if workerLeaves[i].TokenID != ev.GeneratedTokenIDs[i] {
			return Sample{}, fmt.Errorf("%w: Worker value at position %d names token %d, the committed token is %d",
				ErrWorkerEvidenceForged, i, workerLeaves[i].TokenID, ev.GeneratedTokenIDs[i])
		}
	}
	// The billing check runs before the recompute: the Worker's input ids
	// must be input.bin (package C round 5 ruling 1), or the recompute would
	// only confirm a generation on a substituted prompt.
	billing, err := c.billingCheck(ctx, in, f, modelHex, input, ev, generation.Params.MaxOutputTokens)
	if err != nil {
		return Sample{}, err
	}
	taskHex := hex.EncodeToString(in.TaskID[:])
	resp, err := c.Model.Verify(ctx, modelservice.VerifyRequest{
		RequestID: "v1-verify-" + taskHex, ModelServiceID: c.ModelServiceID, JobID: "v1-verify-" + taskHex, TaskID: taskHex,
		ModelID: modelHex, ProfileVersion: version, RequestDigest: in.TaskID[:], Capability: modelservice.CapabilityLLMTextV1,
		Sample: in.TaskID[:], TokenIDs: modelservice.TokenIDs{Input: ev.InputTokenIDs, Generated: ev.GeneratedTokenIDs},
		Generation: &generation, GenerationParamsDigest: gpDigest[:],
	})
	if err != nil {
		var fault *modelservice.Fault
		if errors.As(err, &fault) && fault.Code == modelservice.FaultCodeTokenBudgetExceeded {
			// The Worker generated more tokens than the order allowed: its
			// own evidence says so. Any other model failure is this node's.
			return Sample{}, fmt.Errorf("%w: %v", ErrWorkerEvidenceInvalid, err)
		}
		return Sample{}, fmt.Errorf("model verify: %w", err)
	}
	if resp.Error != nil {
		return Sample{}, fmt.Errorf("model verify failed: %s", resp.Error.Code)
	}
	if !bytes.Equal(resp.GenerationParamsDigest, gpDigest[:]) {
		return Sample{}, fmt.Errorf("model verification answered another generation_params_digest")
	}
	if len(resp.VerifierValues) != len(ev.GeneratedTokenIDs) {
		return Sample{}, fmt.Errorf("model service returned %d values for %d generated tokens", len(resp.VerifierValues), len(ev.GeneratedTokenIDs))
	}
	verifierLeaves, err := metric.ValueLeaves(resp.VerifierValues, binding.RequiredTopK)
	if err != nil {
		return Sample{}, fmt.Errorf("frame verifier values: %w", err)
	}
	verifierRoot, err := nodewire.VerifierValueRoot(nodewire.VerifierValueBindingV1{ChainID: in.ChainID, TaskID: in.TaskID[:],
		TaskHash: f.AcceptedTaskHash, VerifyRound: nodewire.V1PanelVerifyRound, VerifierOperatorAddress: in.Verifier,
		RequiredTopK: binding.RequiredTopK}, verifierLeaves)
	if err != nil {
		return Sample{}, err
	}
	// The locked profile's aggregation decides the summary (I8, audit M1): the
	// anomaly-budget aggregation (capped mean, tails within the budget) with
	// its stricter comparison, in which a position the Worker filled and this
	// Verifier did not is this node's failure, never a missing position the
	// Worker answers for (audit H1); otherwise SummaryV3, as before.
	compare, build := metric.CompareLeavesV3, metric.BuildV3
	if binding.IsAnomalyBudget() {
		compare, build = metric.CompareLeavesV1PanelV3, metric.BuildV1PanelV3
	}
	samples, err := compare(binding.Spec, binding.RequiredTopK, workerLeaves, verifierLeaves)
	if err != nil {
		return Sample{}, fmt.Errorf("compare value trees: %w", err)
	}
	material, err := build(binding, verifierRoot, samples)
	if err != nil {
		return Sample{}, fmt.Errorf("derive metric material: %w", err)
	}
	units := uint64(len(ev.GeneratedTokenIDs))
	verdict, err := billing.Verdict(f)
	if err != nil {
		return Sample{}, err
	}

	return Sample{MetricSummary: material.Summary, BillingCheckVerdict: verdict, VerifiedBillingUnits: units, BillingNote: billing.Reason,
		DigestClue:      billing.DigestClue(f),
		MetricLeafCount: uint32(material.LeafCount), MetricRoot: material.Root.String(), AggregateProofHash: material.AggregateProof.Hash.String(),
		GenerationParamsDigest: hex.EncodeToString(r.GetGenerationParamsDigest()), AcceptedTaskHash: hex.EncodeToString(f.AcceptedTaskHash)}, nil
}

// BillingVerdict is the Verifier's billing check verdict (C6 N-11, shared
// rule dispatch.EvaluateV1VerifierBillingCheck). selfConsistent is false when
// the material itself proves the receipt's quantity inflated. A
// SUSPECTED_MISMATCH attestation needs the canonical content digest
// recomputed; without it the verdict is DIGEST_CLUE_REFER_ARB (the reference
// group decides; never a wrong vote, never a hard reject).
func BillingVerdict(f Facts, measuredUnits uint64, selfConsistent bool, recomputedDigest []byte) (uint32, error) {
	class, onChain := uint32(0), []byte(nil)
	if b := f.Billing; b != nil {
		class, onChain = uint32(b.GetBillingAnomalyClass()), b.GetAttestedBillingDigest()
	}
	if selfConsistent && class == dispatch.BillingAnomalySuspectedMismatch && len(recomputedDigest) == 0 {
		// This node cannot recompute the digest, so it has no clue to give
		// (the chain charges an unconfirmed clue as a miss, CHAINFIX1 F).
		return dispatch.BillingCheckVerdictPassed, nil
	}
	_ = measuredUnits
	return dispatch.EvaluateV1VerifierBillingCheck(class, onChain, selfConsistent, recomputedDigest)
}

// IsStepSampled reports whether the panel judges the task by step slots.
func IsStepSampled(view *taskv1.V1AuditMaterialViewV1) bool {
	j := view.GetPanel().GetJudge()
	return j != nil && len(j.GetStepPassMaxFp_1E6()) > 0 && len(j.GetStepHardRejectMinFp_1E6()) > 0
}

// Router sends a task to the step computer when the panel judges it by step
// slots, and to the teacher-forcing text computer otherwise (a logprob-judged
// media profile included): the panel's judge mode decides, never the task
// type (round 1, 问题 3).
type Router struct {
	Text Computer
	Step Computer
}

// Compute implements Computer.
func (r Router) Compute(ctx context.Context, in ComputeInput) (Sample, error) {
	if IsStepSampled(in.View) {
		if r.Step == nil {
			return Sample{}, fmt.Errorf("this node has no step-sampling checker for task type %s", in.Facts.TaskType)
		}
		return r.Step.Compute(ctx, in)
	}
	if r.Text == nil {
		return Sample{}, fmt.Errorf("this node has no text recompute")
	}
	return r.Text.Compute(ctx, in)
}
