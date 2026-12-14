package v1verify

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/modelservice"
)

// TextBilling runs the Verifier's text billing check on a checked bundle
// (C6 §3.2, package C round 1 问题 7):
//
//   - the input token ids the Worker committed are bound to input.bin: the
//     locked tokenizer, rendering input.bin as this node's inference path
//     does, gives the same ids, or ids that decode to the same bytes and
//     differ in count by at most dispatch.V1InputTokenExactTolerance (a
//     template boundary);
//   - the billed input token count is at most the recomputed count plus the
//     same tolerance;
//   - the generated token ids are at least the receipt's count;
//   - with the profile's billing template spec, the generated ids are checked
//     for illegal special and stop tokens and against the delivered text with
//     dispatch.VerifyTextTokenBilling (the Task Builders' rule), which also
//     recomputes the attested billing digest the chain's SUSPECTED_MISMATCH
//     names.
//
// Only the count checks are the material contradicting itself (MISMATCH).
// A rendering of input.bin that differs from the Worker's input ids is
// InputDisagrees: TextComputer reports it WORKER_EVIDENCE_INVALID and the
// reference group concludes HARD_REJECT on it (round 5 ruling 1; the template
// is pinned by the manifest and a clock-reading one is not judgeable, so the
// rendering is deterministic). A disagreement found by the fourth check never
// convicts: the delivered text is not bound by the receipt.
type TextBilling struct {
	Tokenizer modelservice.OrderInputTokenizer
	// Spec is the billing template spec of a model profile (the files the
	// Task Builders load, dispatch.LoadBillingTemplateSpecsFromDir); nil or
	// false: none held, the fourth check is skipped (RULE_UNCOVERED).
	Spec func(modelID string, profileVersion uint32) (*dispatch.BillingTemplateSpecV1, bool)
	// BilledInputTokens reads the order's billed input token count from the
	// chain; nil or not ok: the Worker's committed input ids are the count.
	BilledInputTokens func(ctx context.Context, taskID [32]byte) (uint64, bool, error)
}

// TextBillingInput is one task's material for the check.
type TextBillingInput struct {
	ChainID        string
	TaskID         [32]byte
	ModelID        string // 64-hex
	ProfileVersion uint32
	Facts          Facts
	Input, Output  []byte
	InputIDs       []uint32
	GeneratedIDs   []uint32
	MaxOutputTks   uint64
}

// TextBillingResult is what the check found.
type TextBillingResult struct {
	// SelfConsistent is false when the material itself proves the billing
	// inflated (MISMATCH).
	SelfConsistent bool
	// InputDisagrees: this node's rendering of input.bin is not the Worker's
	// input ids (sent to the reference group, never a mismatch).
	InputDisagrees bool
	// ContentDisagrees: the fourth check found the generated ids disagree
	// with the delivered text; RecomputedDigest is its attested digest.
	ContentDisagrees bool
	RecomputedDigest []byte
	Reason           string
}

// ErrNoTokenizer: this node's model service cannot tokenize the order input
// (its own configuration; never a report).
var ErrNoTokenizer = errors.New("this node's model service cannot tokenize the order input")

// Check runs the check. An error is this node's failure.
func (b TextBilling) Check(ctx context.Context, in TextBillingInput) (TextBillingResult, error) {
	ok := TextBillingResult{SelfConsistent: true}
	r := in.Facts.Receipt
	if uint64(len(in.GeneratedIDs)) < r.GetGeneratedTokenCount() {
		return TextBillingResult{Reason: fmt.Sprintf("the evidence holds %d generated tokens, the receipt bills %d", len(in.GeneratedIDs), r.GetGeneratedTokenCount())}, nil
	}
	if b.Tokenizer == nil {
		return TextBillingResult{}, ErrNoTokenizer
	}
	version := fmt.Sprintf("%d", in.ProfileVersion)
	verIDs, err := b.Tokenizer.TokenizeOrderInput(ctx, in.ModelID, version, in.Input)
	if err != nil {
		return TextBillingResult{}, fmt.Errorf("tokenize input.bin: %w", err)
	}
	if !equalIDs(verIDs, in.InputIDs) {
		mine, err := b.Tokenizer.DetokenizeIDs(ctx, in.ModelID, version, verIDs)
		if err != nil {
			return TextBillingResult{}, fmt.Errorf("decode the recomputed input ids: %w", err)
		}
		theirs, err := b.Tokenizer.DetokenizeIDs(ctx, in.ModelID, version, in.InputIDs)
		if err != nil {
			return TextBillingResult{}, fmt.Errorf("decode the Worker's input ids: %w", err)
		}
		diff := absDiff(uint64(len(verIDs)), uint64(len(in.InputIDs)))
		if !bytes.Equal(mine, theirs) || diff > dispatch.V1InputTokenExactTolerance {
			ok.InputDisagrees = true
			ok.Reason = fmt.Sprintf("the Worker's %d input token ids are not this node's rendering of input.bin (%d ids, same text: %v)",
				len(in.InputIDs), len(verIDs), bytes.Equal(mine, theirs))
		}
	}
	billed := uint64(len(in.InputIDs))
	if b.BilledInputTokens != nil {
		n, has, err := b.BilledInputTokens(ctx, in.TaskID)
		if err != nil {
			return TextBillingResult{}, fmt.Errorf("billed input tokens: %w", err)
		}
		if has {
			billed = n
		}
	}
	if !dispatch.InputTokensWithinV1AuditTolerance(billed, uint64(len(verIDs))) {
		why := fmt.Sprintf("%d input tokens billed, this node's rendering of input.bin has %d", billed, len(verIDs))
		if ok.InputDisagrees {
			// The count rests on a rendering that already differs from the
			// Worker's: the reference group decides.
			ok.Reason += "; " + why
		} else {
			return TextBillingResult{Reason: why}, nil
		}
	}
	if b.Spec == nil {
		return ok, nil
	}
	spec, has := b.Spec(in.ModelID, in.ProfileVersion)
	if !has || spec == nil {
		return ok, nil
	}
	seg, used, uncovered := dispatch.ExtractCanonicalTextSegments(in.Output, *spec)
	if uncovered != "" {
		return ok, nil
	}
	if in.MaxOutputTks > 0 {
		used.MaxOutputTokens = in.MaxOutputTks
	}
	res, err := dispatch.VerifyTextTokenBilling(dispatch.TextBillingVerifyInput{ChainID: in.ChainID, TaskID: in.TaskID,
		ClaimedCompletionTokens: r.GetGeneratedTokenCount(), GeneratedTokenIDs: in.GeneratedIDs,
		VisibleUTF8: seg.VisibleUTF8, ReasoningUTF8: seg.ReasoningUTF8, ToolCalls: seg.ToolCalls, Spec: &used})
	if err != nil {
		return TextBillingResult{}, fmt.Errorf("text billing rule: %w", err)
	}
	if res.AnomalyClass == dispatch.BillingAnomalySuspectedMismatch {
		ok.ContentDisagrees, ok.RecomputedDigest = true, bytes.Clone(res.AttestedBillingDigest[:])
		ok.Reason = strings.TrimPrefix(ok.Reason+"; "+res.Reason, "; ")
	}
	return ok, nil
}

// Verdict maps the check onto billing_check_verdict against the chain's
// attestation (CHAINFIX1 F, the digest clue):
//   - MISMATCH only when the material itself proves the billing inflated;
//   - on a SUSPECTED_MISMATCH task: PASSED when this node recomputes the Task
//     Builder's attested digest (dispatch.EvaluateV1VerifierBillingCheck),
//     otherwise DIGEST_CLUE_REFER_ARB -- the Builder's digest is not
//     reproduced, which the reference group confirms;
//   - on any other task PASSED: the chain takes a clue only on a
//     SUSPECTED_MISMATCH task, and a disagreement found only against
//     unbound bytes (the delivered text, this node's rendering of input.bin)
//     never convicts. It stays in Reason.
func (res TextBillingResult) Verdict(f Facts) (uint32, error) {
	if !res.SelfConsistent {
		return dispatch.BillingCheckVerdictMismatch, nil
	}
	class, onChain := uint32(0), []byte(nil)
	if b := f.Billing; b != nil {
		class, onChain = uint32(b.GetBillingAnomalyClass()), b.GetAttestedBillingDigest()
	}
	if class == dispatch.BillingAnomalySuspectedMismatch {
		if !res.ContentDisagrees {
			return dispatch.BillingCheckVerdictDigestClueReferArb, nil
		}
		return dispatch.EvaluateV1VerifierBillingCheck(class, onChain, true, res.RecomputedDigest)
	}
	return dispatch.BillingCheckVerdictPassed, nil
}

// DigestMismatchConfirmed reports, on a SUSPECTED_MISMATCH task, that this
// node does not reproduce the Task Builder's attested digest.
func (res TextBillingResult) DigestMismatchConfirmed(f Facts) bool {
	v, err := res.Verdict(f)
	return err == nil && res.SelfConsistent && v == dispatch.BillingCheckVerdictDigestClueReferArb
}

// DigestClue is the reference verdict's finding about a digest clue
// (CHAINFIX1 F): stated explicitly on every SUSPECTED_MISMATCH task this node
// recomputed (confirmed or refuted), none elsewhere.
func (res TextBillingResult) DigestClue(f Facts) uint8 {
	if f.Billing == nil || uint32(f.Billing.GetBillingAnomalyClass()) != dispatch.BillingAnomalySuspectedMismatch {
		return DigestClueNone
	}
	if res.DigestMismatchConfirmed(f) {
		return DigestClueConfirmed
	}
	return DigestClueRefuted
}

func equalIDs(a, b []uint32) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func absDiff(a, b uint64) uint64 {
	if a > b {
		return a - b
	}
	return b - a
}
