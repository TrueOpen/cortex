package txclient

import (
	"context"
	"testing"
)

// I5 item 3: a V1 panel seat's commit reserves what the I5 run measured beyond its simulation
// (at most 10,745 gas) plus about 30%, not the D9 100,000; other commits keep 100,000.
func TestI5V1PanelCommitReserve(t *testing.T) {
	commit := validPayload(t, MsgSubmitVerifyCommit)
	if got := requestGasReserve(Request{Kind: MsgSubmitVerifyCommit, Payload: commit, V1Panel: true}); got != 14_000 {
		t.Fatalf("V1 commit reserve = %d, want 14000", got)
	}
	if got := requestGasReserve(Request{Kind: MsgSubmitVerifyCommit, Payload: commit}); got != 100_000 {
		t.Fatalf("anchor / legacy commit reserve = %d, want 100000", got)
	}
	if v1PanelCommitGasReserve < 10_745*13/10 {
		t.Fatalf("reserve %d below the measured gap + 30%%", v1PanelCommitGasReserve)
	}
	// V1Panel touches commits only: a V1 reveal keeps its own reserve, a schema 3 result the D9 one.
	reveal, err := MarshalMessage(MsgSubmitVerifyResult, v1Result())
	if err != nil {
		t.Fatal(err)
	}
	if got := requestGasReserve(Request{Kind: MsgSubmitVerifyResult, Payload: reveal, V1Panel: true}); got != 6_500 {
		t.Fatalf("V1 reveal reserve = %d", got)
	}
	if got := requestGasReserve(Request{Kind: MsgSubmitVerifyResult, Payload: validPayload(t, MsgSubmitVerifyResult), V1Panel: true}); got != 200_000 {
		t.Fatalf("schema 3 result reserve = %d", got)
	}
}

// The broadcaster signs a V1 commit with (simulation + 14,000) x 1.3 + 20,000 and its fee at the
// chain price: a commit simulated at 104,626 (the largest V1 commit gas_used of the I5 run) goes
// out at about 174,000 gas (about 870 uusdc at 0.005) instead of about 286,000 (1,430 uusdc).
func TestI5BroadcasterSignsAV1CommitWithTheSmallReserve(t *testing.T) {
	for _, tc := range []struct {
		v1   bool
		want uint64
	}{{true, (104_626+14_000)*13/10 + 20_000}, {false, (104_626+100_000)*13/10 + 20_000}} {
		signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
		rpc := &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
			results: []BroadcastResult{{Code: CodeOK, TxHash: "0xaccepted"}}}, used: 104_626}
		b := feeBroadcaster(rpc, signer, "0.005")
		req := Request{TaskID: "task-1", Kind: MsgSubmitVerifyCommit, Payload: validPayload(t, MsgSubmitVerifyCommit), GasPayer: "cortex1operator",
			FeeCap: Coin{Amount: 50_000, Denom: "uusdc"}, MaterialDigest: digest("material-1"), V1Panel: tc.v1}
		if _, err := b.Submit(context.Background(), req); err != nil {
			t.Fatalf("Submit: %v", err)
		}
		last := signer.requests[len(signer.requests)-1]
		if last.GasLimit != tc.want {
			t.Fatalf("v1=%v commit gas = %d, want %d", tc.v1, last.GasLimit, tc.want)
		}
		// I6: a commit is a protocol transaction and carries no fee at 0.005.
		if last.Fee.Amount != 0 {
			t.Fatalf("fee %d, want none", last.Fee.Amount)
		}
	}
}
