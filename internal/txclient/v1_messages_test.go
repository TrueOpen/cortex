package txclient

import (
	"encoding/hex"
	"strings"
	"testing"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func h32(b byte) ProtoBytes32 { return ProtoBytes32(strings.Repeat(hex.EncodeToString([]byte{b}), 32)) }

func v1Result() SubmitVerifyResultMessage {
	zero := ProtoBytes32(strings.Repeat("00", 32))
	return SubmitVerifyResultMessage{SubmitterAddress: "trueopen1service", Receipt: ResultReceiptMessage{
		SchemaVersion: ResultReceiptSchemaVersionV1Panel, ChainID: "c", TaskID: h32(1), VerifyRound: 1,
		VerifierOperatorAddress: "trueopen1op", ServiceAuthorizationNonce: 3, GenerationParamsDigest: h32(2),
		MetricRoot: zero, AggregateProofHash: zero, VerifierEvidenceBundleHash: zero, Salt: h32(4), ExpiryHeight: 300,
		ServiceSignature: ProtoBytes(strings.Repeat("ab", 64)), VerifierValueRoot: h32(5), VerifierEvidenceKeyCommitment: zero,
		BillingCheckVerdict: BillingCheckVerdictPassed, VerifiedBillingUnits: 420,
		ProofVerdict: &ProofVerdictResultMessage{PrimaryMetricsFP1e6: []ProtoUint32{0, 1000000}},
	}}
}

// A V1 panel reveal (schema 4) round-trips the legacy validator; its payload
// carries fields 21, 22 and only fields 6, 7 of proof_verdict.
func TestV1PanelResultPayload(t *testing.T) {
	payload, err := MarshalMessage(MsgSubmitVerifyResult, v1Result())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"billing_check_verdict":"BILLING_CHECK_VERDICT_V1_PASSED"`, `"verified_billing_units":"420"`, `"primary_metrics_fp_1e6":[0,1000000]`} {
		if !strings.Contains(string(payload), want) {
			t.Fatalf("payload lacks %s: %s", want, payload)
		}
	}
	if strings.Contains(string(payload), "opening_hash") {
		t.Fatalf("a V1 reveal carries no anchor fields: %s", payload)
	}
	if err := ValidateMessagePayload(MsgSubmitVerifyResult, payload); err != nil {
		t.Fatal(err)
	}
	bad := v1Result()
	bad.Receipt.BillingCheckVerdict = ""
	if _, err := MarshalMessage(MsgSubmitVerifyResult, bad); err == nil {
		t.Fatal("a V1 reveal without a billing verdict must be refused")
	}
	bad = v1Result()
	bad.Receipt.ProofVerdict.Verdict = AnchorVerdictPass
	if _, err := MarshalMessage(MsgSubmitVerifyResult, bad); err == nil {
		t.Fatal("a V1 reveal with anchor verdict fields must be refused")
	}
	bad = v1Result()
	bad.Receipt.SchemaVersion = ResultReceiptSchemaVersionV3
	if _, err := MarshalMessage(MsgSubmitVerifyResult, bad); err == nil {
		t.Fatal("a schema 3 receipt with V1 billing fields must be refused")
	}
}

// A V1 report has no bitmap; a legacy report still needs one.
func TestV1ReportShape(t *testing.T) {
	v1 := ReportDataUnavailableMessage{TaskID: h32(1), VerifyRound: 1, SubmitterAddress: "trueopen1service",
		EvidenceKind: EvidenceKindUnspecified, Reason: DataUnavailableReasonBuilderUnavailable}
	payload, err := MarshalMessage(MsgReportDataUnavailable, v1)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "bitmap") {
		t.Fatalf("V1 report carries a bitmap: %s", payload)
	}
	if err := ValidateMessagePayload(MsgReportDataUnavailable, payload); err != nil {
		t.Fatal(err)
	}
	noReason := v1
	noReason.Reason = ""
	if _, err := MarshalMessage(MsgReportDataUnavailable, noReason); err == nil {
		t.Fatal("a report without bitmap and reason must be refused")
	}
	round2 := v1
	round2.VerifyRound = 2
	if _, err := MarshalMessage(MsgReportDataUnavailable, round2); err == nil {
		t.Fatal("a bitmap-less report must be round 1")
	}
}

func TestV1OperatorAndReferenceKinds(t *testing.T) {
	for _, k := range V1OperatorMsgKinds {
		if !k.Valid() {
			t.Fatalf("%s not a valid kind", k)
		}
	}
	ok := &taskv1.MsgSubmitReferenceVerdict{TaskId: make([]byte, 32), ReferenceOperator: "trueopen1op",
		BillingCheckVerdict: taskv1.BillingCheckVerdictV1_BILLING_CHECK_VERDICT_V1_PASSED, MetricSummary: &taskv1.MetricSummaryV1{}}
	payload, err := MarshalDispatchMessage(MsgSubmitReferenceVerdict, ok)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMessagePayload(MsgSubmitReferenceVerdict, payload); err != nil {
		t.Fatal(err)
	}
	if _, err := MarshalDispatchMessage(MsgSubmitReferenceVerdict, &taskv1.MsgSubmitReferenceVerdict{TaskId: make([]byte, 32), ReferenceOperator: "x"}); err == nil {
		t.Fatal("a reference verdict without a billing verdict must be refused")
	}
	if _, err := MarshalDispatchMessage(MsgSwitchServiceRoleLock, &hubv1.MsgSwitchServiceRoleLock{OperatorAddress: "x"}); err == nil {
		t.Fatal("a role switch without a role must be refused")
	}
	if _, err := MarshalDispatchMessage(MsgSwitchServiceRoleLock, &hubv1.MsgSwitchServiceRoleLock{OperatorAddress: "x",
		NewRole: hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER}); err != nil {
		t.Fatal(err)
	}
	if _, err := MarshalDispatchMessage(MsgDeclareOperatorEnvClass, &taskv1.MsgDeclareOperatorEnvClass{OperatorAddress: "x", EnvClassId: "e", ModelId: make([]byte, 31)}); err == nil {
		t.Fatal("a short model id must be refused")
	}
	if _, err := MarshalDispatchMessage(MsgSetVerifierCapacity, &hubv1.MsgSetVerifierCapacity{OperatorAddress: "x"}); err == nil {
		t.Fatal("zero capacity must be refused")
	}
}
