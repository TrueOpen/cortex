package builderclient

import (
	"encoding/hex"
	"fmt"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/nodewire"
	bussharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	bustaskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// This file is the bridge between the two frozen authorities Cortex speaks:
//
//   - internal/nodewire owns the H_FIELDS_V1 signing digests of the chain-bound
//     materials (handraises, result receipts). Digests are computed there and
//     only there.
//   - proto/task/v1 owns the protobuf wire encoding those materials travel
//     in to the Builder (and, byte for byte, in the chain Msgs the Builder
//     relays). Payload bytes are marshalled from the proto forms and only
//     from them.
//
// The retired trueopen-cjson-v1 payload structs and the Nexus-local legacy
// VerifyResult shape are gone: what a Cortex signs is the frozen task.v1
// message, and the bytes it signs over are the bytes the Builder submits on
// chain, with no JSON copy in between.

func dutyProto(duty nodewire.Duty) (bussharedv1.Duty, error) {
	switch duty {
	case nodewire.DutyWorker:
		return bussharedv1.Duty_DUTY_WORKER, nil
	case nodewire.DutyVerifier:
		return bussharedv1.Duty_DUTY_VERIFIER, nil
	default:
		return bussharedv1.Duty_DUTY_UNSPECIFIED, fmt.Errorf("duty %d is not a frozen wire duty", duty)
	}
}

func candidateMemberProto(member nodewire.CandidateMemberRefV1) *bustaskv1.CandidateMemberRefV1 {
	return &bustaskv1.CandidateMemberRefV1{
		CandidatePoolSnapshotId: append([]byte(nil), member.CandidatePoolSnapshotID...),
		Slot:                    member.Slot,
		SlotVersion:             member.SlotVersion,
		OperatorAddress:         member.OperatorAddress,
	}
}

// VerifierHandraiseProto projects the digest-authority struct onto the frozen
// wire message.
func VerifierHandraiseProto(handraise nodewire.VerifierHandraiseV1) (*bustaskv1.VerifierHandraiseV1, error) {
	duty, err := dutyProto(handraise.Duty)
	if err != nil {
		return nil, fmt.Errorf("verifier handraise: %w", err)
	}
	if len(handraise.ServiceSignature) != 64 {
		return nil, fmt.Errorf("verifier handraise service_signature must be 64 bytes, got %d", len(handraise.ServiceSignature))
	}
	return &bustaskv1.VerifierHandraiseV1{
		SchemaVersion:             handraise.SchemaVersion,
		ChainId:                   handraise.ChainID,
		TaskId:                    append([]byte(nil), handraise.TaskID...),
		VerifyRound:               handraise.VerifyRound,
		InferReceiptHash:          append([]byte(nil), handraise.InferReceiptHash...),
		OutputHash:                append([]byte(nil), handraise.OutputHash...),
		ModelId:                   append([]byte(nil), handraise.ModelID...),
		ProfileVersion:            handraise.ProfileVersion,
		Member:                    candidateMemberProto(handraise.Member),
		Duty:                      duty,
		ServiceAuthorizationNonce: handraise.ServiceAuthorizationNonce,
		ExpiryHeight:              handraise.ExpiryHeight,
		RecipientPubkey:           append([]byte(nil), handraise.RecipientPubkey...),
		ServiceSignature:          append([]byte(nil), handraise.ServiceSignature...),
	}, nil
}

// ResultReceiptProto projects the signed digest-authority result receipt onto
// the frozen wire message. The optional MetricSummaryV1 members map presence
// exactly: an absent OptionalUint32 stays absent on the wire.
func ResultReceiptProto(receipt nodewire.ResultReceiptV3) (*bustaskv1.ResultReceiptV3, error) {
	if err := validateCompactSignature(receipt.ServiceSignature); err != nil {
		return nil, err
	}
	if _, err := nodewire.ResultReceiptSigningDigest(receipt); err != nil {
		return nil, err
	}
	summary := &bustaskv1.MetricSummaryV1{
		FiniteCount:                receipt.MetricSummary.FiniteCount,
		MissingComparedCount:       receipt.MetricSummary.MissingComparedCount,
		MeanAbsLogprobDiffFp_1E6:   receipt.MetricSummary.MeanAbsLogprobDiffFP1e6,
		AbsLogprobDiffP95Fp_1E6:    receipt.MetricSummary.AbsLogprobDiffP95FP1e6,
		AbsLogprobDiffP99Fp_1E6:    receipt.MetricSummary.AbsLogprobDiffP99FP1e6,
		RankDeltaNonzeroRateFp_1E6: receipt.MetricSummary.RankDeltaNonzeroRateFP1e6,
		ComparedTopkCount:          receipt.MetricSummary.ComparedTopkCount,
		ComparedRankCount:          receipt.MetricSummary.ComparedRankCount,
	}
	if receipt.MetricSummary.TopkJaccardMeanFP1e6.Present {
		value := receipt.MetricSummary.TopkJaccardMeanFP1e6.Value
		summary.TopkJaccardMeanFp_1E6 = &value
	}
	if receipt.MetricSummary.UnionJSP99FP1e6.Present {
		value := receipt.MetricSummary.UnionJSP99FP1e6.Value
		summary.UnionJsP99Fp_1E6 = &value
	}
	out := &bustaskv1.ResultReceiptV3{
		SchemaVersion:                     receipt.SchemaVersion,
		ChainId:                           receipt.ChainID,
		TaskId:                            append([]byte(nil), receipt.TaskID...),
		VerifyRound:                       receipt.VerifyRound,
		VerifierOperatorAddress:           receipt.VerifierOperatorAddress,
		ServiceAuthorizationNonce:         receipt.ServiceAuthorizationNonce,
		GenerationParamsDigest:            append([]byte(nil), receipt.GenerationParamsDigest...),
		MetricRoot:                        append([]byte(nil), receipt.MetricRoot...),
		MetricSummary:                     summary,
		AggregateProofHash:                append([]byte(nil), receipt.AggregateProofHash...),
		VerifierEvidenceBundleHash:        append([]byte(nil), receipt.VerifierEvidenceBundleHash...),
		VerifierEvidenceManifestSizeBytes: receipt.VerifierEvidenceManifestSizeBytes,
		Salt:                              append([]byte(nil), receipt.Salt...),
		ExpiryHeight:                      receipt.ExpiryHeight,
		ServiceSignature:                  append([]byte(nil), receipt.ServiceSignature...),
		VerifierValueRoot:                 append([]byte(nil), receipt.VerifierValueRoot...),
		MetricLeafCount:                   receipt.MetricLeafCount,
		VerifierEvidenceKeyCommitment:     append([]byte(nil), receipt.VerifierEvidenceKeyCommitment...),
	}
	// A panel round reveals a proof verdict (field 20); its logprob fields are
	// empty, the metric summary included.
	if verdict := receipt.ProofVerdict; verdict != nil {
		out.MetricSummary = nil
		out.ProofVerdict = &bustaskv1.ProofVerdictResultV1{
			OpeningHash: append([]byte(nil), verdict.OpeningHash...), ProofHash: append([]byte(nil), verdict.ProofHash...),
			Verdict: bustaskv1.AnchorVerdictV1(verdict.Verdict),
			// An abstention (version 3) carries its reason; the chain refuses
			// a NO_VERDICT reveal without one.
			AbstainReason: bustaskv1.AnchorAbstainReasonV1(verdict.AbstainReason),
		}
		for _, p := range verdict.Verdicts {
			out.ProofVerdict.Verdicts = append(out.ProofVerdict.Verdicts, &bustaskv1.AnchorPositionVerdictV1{
				Position: p.Position, Verdict: bustaskv1.AnchorVerdictV1(p.Verdict),
			})
		}
	}
	return out, nil
}

// CandidateMemberRefMessage is the task-plane carrier of the Keeper candidate
// locator, with the snapshot id in canonical Hash32 hex exactly as the chain
// queries serve it. It is not a wire shape: the bus and the chain both carry
// the bytes form, reached through Nodewire().
type CandidateMemberRefMessage struct {
	CandidatePoolSnapshotID string
	Slot                    uint32
	SlotVersion             uint64
	OperatorAddress         string
}

// Nodewire converts the hex carrier into the digest-authority bytes form.
func (m CandidateMemberRefMessage) Nodewire() (nodewire.CandidateMemberRefV1, error) {
	snapshotID, err := canonicalWireHash(m.CandidatePoolSnapshotID, "member.candidate_pool_snapshot_id")
	if err != nil {
		return nodewire.CandidateMemberRefV1{}, err
	}
	return nodewire.CandidateMemberRefV1{
		CandidatePoolSnapshotID: snapshotID[:],
		Slot:                    m.Slot,
		SlotVersion:             m.SlotVersion,
		OperatorAddress:         m.OperatorAddress,
	}, nil
}

func canonicalWireHash(value, field string) (codec.Hash, error) {
	if len(value) != hex.EncodedLen(len(codec.Hash{})) {
		return codec.Hash{}, fmt.Errorf("%s must be canonical lowercase Hash32 hex", field)
	}
	raw, err := hex.DecodeString(value)
	if err != nil || hex.EncodeToString(raw) != value {
		return codec.Hash{}, fmt.Errorf("%s must be canonical lowercase Hash32 hex", field)
	}
	var hash codec.Hash
	copy(hash[:], raw)
	return hash, nil
}

// CanonicalWireHash exposes the canonical Hash32 hex decoder for consumers
// that project task-plane hex identities into frozen bytes fields.
func CanonicalWireHash(value, field string) (codec.Hash, error) {
	return canonicalWireHash(value, field)
}
