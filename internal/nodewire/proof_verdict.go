package nodewire

import (
	"encoding/binary"
	"fmt"

	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/hfields"
)

// DomainProofVerdictResultV1 frames the value a panel Verifier commits to and
// reveals: its verdict on the Worker's proof.
const DomainProofVerdictResultV1 = "TRUEOPEN_PROOF_VERDICT_RESULT_V1"

// The task.v1.AnchorVerdictV1 numbers a proof verdict may carry.
const (
	AnchorVerdictPass        uint32 = 1
	AnchorVerdictReject      uint32 = 2
	AnchorVerdictUnavailable uint32 = 4
)

// PositionVerdictV1 is one sampled position of a proof verdict. The wire
// message also has a reason string; it is not hashed and Cortex sends none.
type PositionVerdictV1 struct {
	Position uint64
	Verdict  uint32 // AnchorVerdictPass or AnchorVerdictReject
}

// ProofVerdictResultV1 is task.v1.ProofVerdictResultV1, the proof_verdict
// (field 20) of a ResultReceiptV3 that reveals a panel round.
type ProofVerdictResultV1 struct {
	OpeningHash []byte // Hash32, the audit row's
	ProofHash   []byte // Hash32, the audit row's
	Verdict     uint32
	Verdicts    []PositionVerdictV1
}

// ProofVerdictResultDigest derives the verifier_value_root of a panel round:
//
//	H_FIELDS_V1("TRUEOPEN_PROOF_VERDICT_RESULT_V1",
//	  chain_id, task_id, uint32_be(verify_round), verifier address bytes,
//	  opening_hash, proof_hash, uint32_be(verdict), position_verdicts)
//
// position_verdicts is one field: uint32_be(count), then per entry in order
// uint64_be(position) || uint32_be(verdict). The existing
// TRUEOPEN_RESULT_COMMITMENT_V3 preimage contains verifier_value_root, so the
// commit binds the verdict.
func ProofVerdictResultDigest(chainID string, taskID []byte, verifyRound uint32, verifier string, result ProofVerdictResultV1) (codec.Hash, error) {
	chainID, err := canonicalUTF8Field("chain_id", chainID)
	if err != nil {
		return codec.Hash{}, err
	}
	if chainID == "" {
		return codec.Hash{}, fmt.Errorf("chain_id must be non-empty")
	}
	for _, field := range [...]struct {
		name  string
		value []byte
	}{{"task_id", taskID}, {"opening_hash", result.OpeningHash}, {"proof_hash", result.ProofHash}} {
		if _, err := canonicalHash32(field.name, field.value); err != nil {
			return codec.Hash{}, err
		}
	}
	address, err := CanonicalOperatorAddressBytes("verifier_operator_address", verifier)
	if err != nil {
		return codec.Hash{}, err
	}
	positions := make([]byte, 0, 4+12*len(result.Verdicts))
	positions = binary.BigEndian.AppendUint32(positions, uint32(len(result.Verdicts)))
	for _, entry := range result.Verdicts {
		positions = binary.BigEndian.AppendUint64(positions, entry.Position)
		positions = binary.BigEndian.AppendUint32(positions, entry.Verdict)
	}
	return hfields.Digest(DomainProofVerdictResultV1,
		hfields.String(chainID), hfields.Bytes(taskID), hfields.Uint32(verifyRound), hfields.Bytes(address),
		hfields.Bytes(result.OpeningHash), hfields.Bytes(result.ProofHash), hfields.Uint32(result.Verdict),
		hfields.Bytes(positions))
}
