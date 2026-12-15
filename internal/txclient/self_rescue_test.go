package txclient

import (
	"bytes"
	"testing"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func TestMaterialSelfRescueKind(t *testing.T) {
	if !MsgSubmitSignedMaterialReceipt.Valid() {
		t.Fatal("self-rescue kind is not valid")
	}
	msg := &taskv1.MsgSubmitSignedMaterialReceipt{SubmitterAddress: "trueopen1service", Receipt: &taskv1.SignedMaterialReceiptV1{
		SchemaVersion: 1, ChainId: "c", TaskId: bytes.Repeat([]byte{1}, 32), MaterialBundleHash: bytes.Repeat([]byte{2}, 32),
		AuditKeyFingerprint: bytes.Repeat([]byte{3}, 32), BuilderServiceSignature: bytes.Repeat([]byte{4}, 64),
		BuilderOperatorAddress: "trueopen1builder", LockedVersionId: "v",
	}}
	payload, err := MarshalDispatchMessage(MsgSubmitSignedMaterialReceipt, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMessagePayload(MsgSubmitSignedMaterialReceipt, payload); err != nil {
		t.Fatal(err)
	}
	msg.Receipt.BuilderServiceSignature = nil
	if _, err := MarshalDispatchMessage(MsgSubmitSignedMaterialReceipt, msg); err == nil {
		t.Fatal("unsigned receipt accepted")
	}
}
