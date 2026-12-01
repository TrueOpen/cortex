package builderclient

import (
	"bytes"
	"testing"

	"github.com/TrueOpen/cortex/internal/nodewire"
	bustaskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// A panel round's result reaches a relaying Builder with its proof verdict and
// without logprob content.
func TestResultReceiptProtoCarriesTheProofVerdict(t *testing.T) {
	verifier, err := nodewire.CanonicalOperatorAddressString("trueopen", bytes.Repeat([]byte{0x22}, 20))
	if err != nil {
		t.Fatal(err)
	}
	verdict := nodewire.ProofVerdictResultV1{
		OpeningHash: bytes.Repeat([]byte{0x33}, 32), ProofHash: bytes.Repeat([]byte{0x44}, 32), Verdict: nodewire.AnchorVerdictReject,
		Verdicts: []nodewire.PositionVerdictV1{{Position: 5, Verdict: nodewire.AnchorVerdictPass}, {Position: 9, Verdict: nodewire.AnchorVerdictReject}},
	}
	task := bytes.Repeat([]byte{0x11}, 32)
	root, err := nodewire.ProofVerdictResultDigest("c", task, 2, verifier, verdict)
	if err != nil {
		t.Fatal(err)
	}
	receipt := nodewire.ResultReceiptV3{
		SchemaVersion: 3, ChainID: "c", TaskID: task, VerifyRound: 2, VerifierOperatorAddress: verifier, ServiceAuthorizationNonce: 1,
		GenerationParamsDigest: bytes.Repeat([]byte{0x66}, 32), MetricRoot: make([]byte, 32), AggregateProofHash: make([]byte, 32),
		VerifierEvidenceBundleHash: make([]byte, 32), VerifierEvidenceKeyCommitment: make([]byte, 32),
		Salt: bytes.Repeat([]byte{0x0a}, 32), ExpiryHeight: 160, VerifierValueRoot: root[:],
		ServiceSignature: bytes.Repeat([]byte{0x01}, 64), ProofVerdict: &verdict,
	}
	wire, err := ResultReceiptProto(receipt)
	if err != nil {
		t.Fatal(err)
	}
	got := wire.GetProofVerdict()
	if got == nil || got.GetVerdict() != bustaskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT || len(got.GetVerdicts()) != 2 ||
		got.GetVerdicts()[1].GetPosition() != 9 || got.GetVerdicts()[1].GetVerdict() != bustaskv1.AnchorVerdictV1_ANCHOR_VERDICT_V1_REJECT ||
		!bytes.Equal(got.GetOpeningHash(), verdict.OpeningHash) || !bytes.Equal(got.GetProofHash(), verdict.ProofHash) {
		t.Fatalf("proof verdict on the wire: %v", got)
	}
	if wire.GetMetricSummary() != nil || wire.GetMetricLeafCount() != 0 {
		t.Fatal("a proof verdict result carries no metric summary")
	}
	// A verdict the value root does not commit to is refused before it is sent.
	other := verdict
	other.Verdict = nodewire.AnchorVerdictUnavailable
	other.Verdicts = nil
	receipt.ProofVerdict = &other
	if _, err := ResultReceiptProto(receipt); err == nil {
		t.Fatal("a receipt whose verdict is not the one its root commits to was encoded")
	}
}
