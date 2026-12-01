package txclient

import (
	"encoding/json"
	"strings"
	"testing"
)

func proofVerdictResult() SubmitVerifyResultMessage {
	h := func(b string) ProtoBytes32 { return ProtoBytes32(strings.Repeat(b, 32)) }
	return SubmitVerifyResultMessage{
		Receipt: ResultReceiptMessage{
			SchemaVersion: ResultReceiptSchemaVersionV3, ChainID: "c", TaskID: h("11"), VerifyRound: 2,
			VerifierOperatorAddress: "trueopen1verifier", ServiceAuthorizationNonce: 3,
			GenerationParamsDigest: h("66"), MetricRoot: h("00"), AggregateProofHash: h("00"), VerifierEvidenceBundleHash: h("00"),
			Salt: h("0a"), ExpiryHeight: 160, ServiceSignature: ProtoBytes(strings.Repeat("ab", 64)),
			VerifierValueRoot: h("77"), VerifierEvidenceKeyCommitment: h("00"),
			ProofVerdict: &ProofVerdictResultMessage{
				OpeningHash: h("33"), ProofHash: h("44"), Verdict: AnchorVerdictReject,
				Verdicts: []AnchorPositionVerdictMessage{{Position: 5, Verdict: AnchorVerdictPass}, {Position: 9, Verdict: AnchorVerdictReject}},
			},
		},
		SubmitterAddress: "trueopen1service",
	}
}

// The result of a Verifier panel round is MsgSubmitVerifyResult with a proof
// verdict and empty logprob fields, for rounds 2 to 4.
func TestProofVerdictResultMessage(t *testing.T) {
	good := proofVerdictResult()
	payload, err := MarshalMessage(MsgSubmitVerifyResult, good)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMessagePayload(MsgSubmitVerifyResult, payload); err != nil {
		t.Fatal(err)
	}
	var decoded struct {
		Receipt struct {
			ProofVerdict json.RawMessage `json:"proof_verdict"`
		} `json:"receipt"`
	}
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatal(err)
	}
	verdict := string(decoded.Receipt.ProofVerdict)
	for _, want := range []string{`"opening_hash"`, `"proof_hash"`, `"verdict":"ANCHOR_VERDICT_V1_REJECT"`, `"position":"5"`, `"verdict":"ANCHOR_VERDICT_V1_PASS"`} {
		if !strings.Contains(verdict, want) {
			t.Fatalf("proof_verdict %s lacks %s", verdict, want)
		}
	}
	for _, round := range []ProtoUint32{3, 4} {
		m := proofVerdictResult()
		m.Receipt.VerifyRound = round
		if _, err := MarshalMessage(MsgSubmitVerifyResult, m); err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
	}
	unavailable := proofVerdictResult()
	unavailable.Receipt.ProofVerdict.Verdict, unavailable.Receipt.ProofVerdict.Verdicts = AnchorVerdictUnavailable, nil
	if _, err := MarshalMessage(MsgSubmitVerifyResult, unavailable); err != nil {
		t.Fatalf("UNAVAILABLE: %v", err)
	}
	zero := ProtoBytes32(strings.Repeat("00", 32))
	for name, mutate := range map[string]func(*SubmitVerifyResultMessage){
		"round 1":                 func(m *SubmitVerifyResultMessage) { m.Receipt.VerifyRound = 1 },
		"round 5":                 func(m *SubmitVerifyResultMessage) { m.Receipt.VerifyRound = 5 },
		"a metric root":           func(m *SubmitVerifyResultMessage) { m.Receipt.MetricRoot = ProtoBytes32(strings.Repeat("01", 32)) },
		"a metric summary":        func(m *SubmitVerifyResultMessage) { m.Receipt.MetricSummary.FiniteCount = 1 },
		"an evidence bundle size": func(m *SubmitVerifyResultMessage) { m.Receipt.VerifierEvidenceManifestSizeBytes = 1 },
		"a zero salt":             func(m *SubmitVerifyResultMessage) { m.Receipt.Salt = zero },
		"no expiry":               func(m *SubmitVerifyResultMessage) { m.Receipt.ExpiryHeight = 0 },
		"no opening hash":         func(m *SubmitVerifyResultMessage) { m.Receipt.ProofVerdict.OpeningHash = "" },
		"PASS with a reject":      func(m *SubmitVerifyResultMessage) { m.Receipt.ProofVerdict.Verdict = AnchorVerdictPass },
		"REJECT without one": func(m *SubmitVerifyResultMessage) {
			m.Receipt.ProofVerdict.Verdicts[1].Verdict = AnchorVerdictPass
		},
		"no positions":               func(m *SubmitVerifyResultMessage) { m.Receipt.ProofVerdict.Verdicts = nil },
		"UNAVAILABLE with positions": func(m *SubmitVerifyResultMessage) { m.Receipt.ProofVerdict.Verdict = AnchorVerdictUnavailable },
		"NO_VERDICT":                 func(m *SubmitVerifyResultMessage) { m.Receipt.ProofVerdict.Verdict = "ANCHOR_VERDICT_V1_NO_VERDICT" },
	} {
		m := proofVerdictResult()
		mutate(&m)
		if _, err := MarshalMessage(MsgSubmitVerifyResult, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A logprob result is unchanged: rounds 1 and 2 only, and a bundle size.
	logprob := proofVerdictResult()
	logprob.Receipt.ProofVerdict = nil
	logprob.Receipt.VerifierEvidenceManifestSizeBytes = 10
	logprob.Receipt.VerifyRound = 3
	if _, err := MarshalMessage(MsgSubmitVerifyResult, logprob); err == nil {
		t.Error("a logprob result of round 3 was accepted")
	}
}

// The commit of a panel round is the unchanged MsgSubmitVerifyCommit; the
// plain panel vote is no longer a message this node can send.
func TestPanelRoundCommitMessageAndRetiredVote(t *testing.T) {
	commit := SubmitVerifyCommitMessage{
		Commit: VerifyCommitMessage{
			SchemaVersion: TaskWireSchemaVersionV1, ChainID: "c", TaskID: ProtoBytes32(strings.Repeat("11", 32)), VerifyRound: 4,
			VerifierOperatorAddress: "trueopen1verifier", ServiceAuthorizationNonce: 3,
			CommitHash: ProtoBytes32(strings.Repeat("22", 32)), ExpiryHeight: 150, ServiceSignature: ProtoBytes(strings.Repeat("ab", 64)),
		},
		SubmitterAddress: "trueopen1service",
	}
	if _, err := MarshalMessage(MsgSubmitVerifyCommit, commit); err != nil {
		t.Fatalf("round 4: %v", err)
	}
	commit.Commit.VerifyRound = 5
	if _, err := MarshalMessage(MsgSubmitVerifyCommit, commit); err == nil {
		t.Fatal("round 5 is no round of any task")
	}
	if Kind("/task.v1.MsgSubmitAnchorPanelVote").Valid() {
		t.Fatal("the plain panel vote is still a message this node sends")
	}
}
