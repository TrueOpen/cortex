package txclient

import (
	"context"
	"testing"
)

// I4 item 4: the chain concludes a V1 panel under an infinite gas meter (node 3b72435), so a V1
// panel reveal and a reference verdict reserve only what the I4 runs measured beyond their
// simulation (at most 4,903 and 4,783 gas, plus about 30%), not the 1,200,000 that paid for the
// whole conclusion. Other results keep the D9 reserve.
func TestI4V1RevealAndVerdictReserveTheMeasuredGapOnly(t *testing.T) {
	v1, err := MarshalMessage(MsgSubmitVerifyResult, v1Result())
	if err != nil {
		t.Fatal(err)
	}
	if got := unsimulatedGasReserve(MsgSubmitVerifyResult, v1); got != 6_500 {
		t.Fatalf("V1 reveal reserve = %d, want 6500", got)
	}
	if got := unsimulatedGasReserve(MsgSubmitReferenceVerdict, nil); got != 6_500 {
		t.Fatalf("reference verdict reserve = %d, want 6500", got)
	}
	if got := unsimulatedGasReserve(MsgSubmitVerifyResult, validPayload(t, MsgSubmitVerifyResult)); got != 200_000 {
		t.Fatalf("schema 3 result reserve = %d, want the D9 200000", got)
	}
	if got := unsimulatedGasReserve(MsgSubmitVerifyResult, []byte("not json")); got != 200_000 {
		t.Fatalf("an unreadable payload keeps the larger reserve, got %d", got)
	}
	// The largest gap I4 measured (a V1 reveal 4,903, a verdict 4,783) plus about 30%.
	if v1PanelResultGasReserve < 4_903*13/10 || v1ReferenceVerdictGasReserve < 4_783*13/10 {
		t.Fatalf("reserves %d / %d are below the measured gaps + 30%%", v1PanelResultGasReserve, v1ReferenceVerdictGasReserve)
	}
}

// The broadcaster signs a V1 reveal with simulation x 1.3 + 20,000 + the V1 reserve: a reveal
// simulated at 118,205 (the largest I4 gap) goes out at about 180,000 gas, not 1,700,000.
func TestI4BroadcasterSignsAV1RevealWithTheSmallReserve(t *testing.T) {
	payload, err := MarshalMessage(MsgSubmitVerifyResult, v1Result())
	if err != nil {
		t.Fatal(err)
	}
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
		results: []BroadcastResult{{Code: CodeOK, TxHash: "0xaccepted"}}}, used: 118_205}
	b := feeBroadcaster(rpc, signer, "0.005")
	req := Request{TaskID: "task-1", Kind: MsgSubmitVerifyResult, Payload: payload, GasPayer: "cortex1operator",
		FeeCap: Coin{Amount: 50_000, Denom: "uusdc"}, MaterialDigest: digest("material-1")}
	if _, err := b.Submit(context.Background(), req); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	last := signer.requests[len(signer.requests)-1]
	if want := uint64((118_205+6_500)*13/10 + 20_000); last.GasLimit != want {
		t.Fatalf("V1 reveal gas = %d, want %d", last.GasLimit, want)
	}
	if last.GasLimit < 123_108 {
		t.Fatalf("gas %d below the largest V1 reveal measured 123108", last.GasLimit)
	}
	// I6: a V1 reveal is a protocol transaction and carries no fee at 0.005.
	if last.Fee.Amount != 0 {
		t.Fatalf("fee %d, want none", last.Fee.Amount)
	}
}
