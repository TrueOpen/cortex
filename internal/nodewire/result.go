package nodewire

// The Verifier result contracts of wire v0.3.0 (task/result_receipt_v3.json).
// The commit binds the Verifier's own value root instead of the reveal payload
// hash, so it can be locked before the Worker's values are readable.

import (
	"bytes"
	"fmt"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/hfields"
)

const (
	DomainResultCommitmentV3             = "TRUEOPEN_RESULT_COMMITMENT_V3"
	DomainResultV3                       = "TRUEOPEN_RESULT_V3"
	DomainVerifierResultPayloadV2        = "TRUEOPEN_VERIFIER_RESULT_PAYLOAD_V2"
	ResultReceiptSchemaVersionV3  uint32 = 3
)

// ResultCommitmentV3 binds the Verifier value root to the task, round, verifier
// and a salt that must never be ZERO32.
type ResultCommitmentV3 struct {
	ChainID                 string
	TaskID                  []byte // Hash32
	TaskHash                []byte // Hash32
	VerifyRound             uint32
	VerifierOperatorAddress string // canonical Bech32; framed as address bytes
	VerifierValueRoot       []byte // Hash32
	Salt                    []byte // Hash32, non-zero
}

// ResultCommitmentHash derives commit_hash.
func ResultCommitmentHash(commitment ResultCommitmentV3) (codec.Hash, error) {
	chainID, err := canonicalUTF8Field("chain_id", commitment.ChainID)
	if err != nil {
		return codec.Hash{}, err
	}
	if chainID == "" {
		return codec.Hash{}, fmt.Errorf("chain_id must be non-empty")
	}
	for _, field := range [...]struct {
		name  string
		value []byte
	}{
		{"task_id", commitment.TaskID}, {"task_hash", commitment.TaskHash},
		{"verifier_value_root", commitment.VerifierValueRoot}, {"salt", commitment.Salt},
	} {
		if _, err := canonicalHash32(field.name, field.value); err != nil {
			return codec.Hash{}, err
		}
	}
	if err := requireNonZero32("salt", commitment.Salt); err != nil {
		return codec.Hash{}, err
	}
	verifier, err := CanonicalOperatorAddressBytes("verifier_operator_address", commitment.VerifierOperatorAddress)
	if err != nil {
		return codec.Hash{}, err
	}
	return hfields.Digest(DomainResultCommitmentV3,
		hfields.String(chainID), hfields.Bytes(commitment.TaskID), hfields.Bytes(commitment.TaskHash),
		hfields.Uint32(commitment.VerifyRound), hfields.Bytes(verifier),
		hfields.Bytes(commitment.VerifierValueRoot), hfields.Bytes(commitment.Salt))
}

// ResultReceiptV3 is the V2 credential plus the Verifier value root, the metric
// leaf count and the reserved Verifier evidence key slot, in schema
// field-number order. Field 18 is ServiceSignature and is excluded from the
// preimage; field 19 is reserved upstream.
type ResultReceiptV3 struct {
	SchemaVersion                     uint32
	ChainID                           string
	TaskID                            []byte // Hash32
	VerifyRound                       uint32
	VerifierOperatorAddress           string // canonical Bech32; framed as address bytes
	ServiceAuthorizationNonce         uint64
	GenerationParamsDigest            []byte // Hash32
	MetricRoot                        []byte // Hash32
	MetricSummary                     MetricSummaryV1
	AggregateProofHash                []byte // Hash32
	VerifierEvidenceBundleHash        []byte // Hash32
	VerifierEvidenceManifestSizeBytes uint64
	Salt                              []byte // Hash32
	ExpiryHeight                      uint64
	VerifierValueRoot                 []byte // Hash32
	MetricLeafCount                   uint32
	VerifierEvidenceKeyCommitment     []byte // Hash32, ZERO32 in plaintext
	ServiceSignature                  []byte // excluded from the preimage
	// ProofVerdict (wire field 20) is set by the Verifier of a panel round and
	// only there. It is not a preimage field: VerifierValueRoot is its digest
	// (ProofVerdictResultDigest), and that is signed.
	ProofVerdict *ProofVerdictResultV1 `json:",omitempty"`
	// BillingCheckVerdict and VerifiedBillingUnits (wire fields 21, 22) are
	// set on a V1 panel reveal (schema_version 4) only; the signing digest
	// frames them after field 18.
	BillingCheckVerdict  uint32 `json:",omitempty"`
	VerifiedBillingUnits uint64 `json:",omitempty"`
	// V1PrimaryMetrics and V1IsolatedPositionBreach travel in proof_verdict
	// fields 6 and 7 of a V1 panel reveal of a step-sampled profile. They are
	// not preimage fields: verifier_value_root binds them
	// (V1PanelValueRoot), and the preimage refuses a receipt whose root does
	// not.
	V1PrimaryMetrics         []uint32 `json:",omitempty"`
	V1IsolatedPositionBreach bool     `json:",omitempty"`
}

// ResultReceiptSigningPreimage frames the seventeen signed fields in schema
// order. MetricSummary is one nested field, as in V2.
func ResultReceiptSigningPreimage(receipt ResultReceiptV3) ([]byte, error) {
	v1Panel := receipt.SchemaVersion == ResultReceiptSchemaVersionV1Panel
	if receipt.SchemaVersion != ResultReceiptSchemaVersionV3 && !v1Panel {
		return nil, fmt.Errorf("result receipt schema_version must be %d (or %d for a V1 panel reveal)",
			ResultReceiptSchemaVersionV3, ResultReceiptSchemaVersionV1Panel)
	}
	if !v1Panel && (receipt.BillingCheckVerdict != 0 || receipt.VerifiedBillingUnits != 0 || len(receipt.V1PrimaryMetrics) != 0 || receipt.V1IsolatedPositionBreach) {
		return nil, fmt.Errorf("the V1 panel fields (billing check, units, step metrics) belong to a schema_version %d receipt only", ResultReceiptSchemaVersionV1Panel)
	}
	chainID, err := canonicalUTF8Field("chain_id", receipt.ChainID)
	if err != nil {
		return nil, err
	}
	verifier, err := CanonicalOperatorAddressBytes("verifier_operator_address", receipt.VerifierOperatorAddress)
	if err != nil {
		return nil, err
	}
	for _, hash := range [...]struct {
		name  string
		value []byte
	}{
		{"task_id", receipt.TaskID},
		{"generation_params_digest", receipt.GenerationParamsDigest},
		{"metric_root", receipt.MetricRoot},
		{"aggregate_proof_hash", receipt.AggregateProofHash},
		{"verifier_evidence_bundle_hash", receipt.VerifierEvidenceBundleHash},
		{"salt", receipt.Salt},
		{"verifier_value_root", receipt.VerifierValueRoot},
	} {
		if _, err := canonicalHash32(hash.name, hash.value); err != nil {
			return nil, err
		}
	}
	if err := requireNonZero32("salt", receipt.Salt); err != nil {
		return nil, err
	}
	if err := requirePlaintextSlot("verifier_evidence_key_commitment", receipt.VerifierEvidenceKeyCommitment); err != nil {
		return nil, err
	}
	// A proof verdict is signed through verifier_value_root, so a receipt whose
	// verdict is not the one its root commits to is refused before it is
	// signed: the signature would cover a verdict other than the one sent.
	if receipt.ProofVerdict != nil && !v1Panel {
		root, err := ProofVerdictResultDigest(chainID, receipt.TaskID, receipt.VerifyRound, receipt.VerifierOperatorAddress, *receipt.ProofVerdict)
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(root[:], receipt.VerifierValueRoot) {
			return nil, fmt.Errorf("verifier_value_root is not the digest of the proof verdict the receipt carries")
		}
	}
	if v1Panel {
		if receipt.ProofVerdict != nil {
			return nil, fmt.Errorf("a V1 panel reveal carries its step metrics in V1PrimaryMetrics, not an anchor proof verdict")
		}
		root, err := V1PanelValueRoot(V1PanelResult{ChainID: chainID, TaskID: receipt.TaskID, VerifyRound: receipt.VerifyRound,
			VerifierOperatorAddress: receipt.VerifierOperatorAddress, MetricSummary: receipt.MetricSummary,
			PrimaryMetrics: receipt.V1PrimaryMetrics, IsolatedPositionBreach: receipt.V1IsolatedPositionBreach,
			BillingCheckVerdict: receipt.BillingCheckVerdict, VerifiedBillingUnits: receipt.VerifiedBillingUnits})
		if err != nil {
			return nil, err
		}
		if !bytes.Equal(root[:], receipt.VerifierValueRoot) {
			return nil, fmt.Errorf("verifier_value_root is not the V1 panel value root of the result the receipt carries")
		}
	}
	// The count is fixed by the summary, so a receipt that disagrees with its
	// own summary is refused before it is signed.
	leaves := uint64(receipt.MetricSummary.FiniteCount) + uint64(receipt.MetricSummary.MissingComparedCount)
	if uint64(receipt.MetricLeafCount) != leaves {
		return nil, fmt.Errorf("metric_leaf_count %d does not equal finite_count + missing_compared_count = %d",
			receipt.MetricLeafCount, leaves)
	}
	fields := []hfields.Field{
		hfields.Uint32(receipt.SchemaVersion),
		hfields.String(chainID),
		hfields.Bytes(receipt.TaskID),
		hfields.Uint32(receipt.VerifyRound),
		hfields.Bytes(verifier),
		hfields.Uint64(receipt.ServiceAuthorizationNonce),
		hfields.Bytes(receipt.GenerationParamsDigest),
		hfields.Bytes(receipt.MetricRoot),
		metricSummaryFrame(receipt.MetricSummary),
		hfields.Bytes(receipt.AggregateProofHash),
		hfields.Bytes(receipt.VerifierEvidenceBundleHash),
		hfields.Uint64(receipt.VerifierEvidenceManifestSizeBytes),
		hfields.Bytes(receipt.Salt),
		hfields.Uint64(receipt.ExpiryHeight),
		hfields.Bytes(receipt.VerifierValueRoot),
		hfields.Uint32(receipt.MetricLeafCount),
		hfields.Bytes(receipt.VerifierEvidenceKeyCommitment),
	}
	// A V1 panel reveal (schema_version 4, C3) frames fields 21 and 22 after
	// field 18; schema_version 3 frames neither.
	if v1Panel {
		fields = append(fields, hfields.Uint32(receipt.BillingCheckVerdict), hfields.Uint64(receipt.VerifiedBillingUnits))
	}
	return hfields.Preimage(DomainResultV3, fields...)
}

// ResultReceiptSigningDigest is the V3 result credential digest.
func ResultReceiptSigningDigest(receipt ResultReceiptV3) (codec.Hash, error) {
	return digestOf(ResultReceiptSigningPreimage(receipt))
}

func requireNonZero32(name string, value []byte) error {
	for _, b := range value {
		if b != 0 {
			return nil
		}
	}
	return fmt.Errorf("%s must not be ZERO32", name)
}
