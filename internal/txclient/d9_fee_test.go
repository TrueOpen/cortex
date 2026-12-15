package txclient

import (
	"context"
	"math/big"
	"strings"
	"testing"
)

func feeBroadcaster(rpc RPC, signer *recordingSigner, price string) *Broadcaster {
	var gp *big.Rat
	if price != "" {
		gp, _ = new(big.Rat).SetString(price)
	}
	return NewBroadcaster(BroadcasterConfig{
		ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 50000, FeeDenom: "uusdc", GasLimit: 250000,
		GasPrice: gp, Signer: signer, RPC: rpc, Confirmer: confirmAlways(),
	})
}

func feeRequest(t *testing.T, kind Kind, capAmount uint64) Request {
	return Request{TaskID: "task-1", Kind: kind, Payload: validPayload(t, kind), GasPayer: "cortex1operator",
		FeeCap: Coin{Amount: capAmount, Denom: "uusdc"}, MaterialDigest: digest("material-1")}
}

// D9 round-01 #6: the gas of a verify result is raised to its simulation (here 499,298); with
// tx.gas_price set the fee follows it, so the node's minimum-gas-prices (mainnet 0.005uusdc) is met.
// I6: a verify result is a V1 protocol transaction and carries no fee; an ordinary kind (model
// support) shows the rule.
func TestFeeFollowsTheSimulatedGas(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
		results: []BroadcastResult{{Code: CodeOK, TxHash: "0xaccepted"}}}, used: 169_460}
	if _, err := feeBroadcaster(rpc, signer, "0.005").Submit(context.Background(), feeRequest(t, MsgDeclareModelSupport, 20000)); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	last := signer.requests[len(signer.requests)-1]
	minFee := (last.GasLimit*5 + 999) / 1000
	if last.Fee.Amount != minFee {
		t.Fatalf("fee %d for %d gas, want gas × 0.005 rounded up = %d", last.Fee.Amount, last.GasLimit, minFee)
	}
	if first := signer.requests[0]; first.Fee.Amount != 1250 {
		t.Fatalf("fee before sizing = %d, want 250000 × 0.005 = 1250", first.Fee.Amount)
	}
}

// I3 item 2: without a price (no tx.gas_price, the chain's price unknown) the fee is 0, not the
// cap; a node that wants more says so and is paid what it asked (next test).
func TestFeeWithoutAGasPriceIsZeroNotTheCap(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}, used: 169_460}
	if _, err := feeBroadcaster(rpc, signer, "").Submit(context.Background(), feeRequest(t, MsgSubmitVerifyResult, 4000)); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	if got := signer.requests[len(signer.requests)-1].Fee.Amount; got != 0 {
		t.Fatalf("fee = %d, want 0 (the cap 4000 is only a bound)", got)
	}
}

// A node whose minimum-gas-prices is above tx.gas_price refuses with "insufficient fee"; the
// transaction is signed again with the fee the node asked for, within the cap, and lands.
func TestInsufficientFeeIsSignedAgainWithTheRequiredFee(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}, results: []BroadcastResult{
		{Code: CodeInsufficientFee, Log: "insufficient fees; got: 250uusdc required: 2500uusdc: insufficient fee"},
		{Code: CodeOK, TxHash: "0xaccepted"},
	}, inclusions: []InclusionResult{{Code: CodeOK, Height: 9, TxHash: "0xaccepted"}}}
	obs, err := feeBroadcaster(rpc, signer, "0.001").Submit(context.Background(), feeRequest(t, MsgSubmitVerifyResult, 5000))
	if err != nil || obs.Rejected {
		t.Fatalf("Submit = %+v, %v", obs, err)
	}
	if len(rpc.broadcasts) != 2 {
		t.Fatalf("broadcasts = %d, want 2", len(rpc.broadcasts))
	}
	if got := signer.requests[len(signer.requests)-1].Fee.Amount; got != 2500 {
		t.Fatalf("fee after the refusal = %d, want 2500", got)
	}
	if obs.Fee.Amount != 2500 {
		t.Fatalf("observed fee = %d, want 2500", obs.Fee.Amount)
	}
}

// A required fee above the cap is not chased: the refusal stands (an ordinary kind; a protocol
// kind's first, zero-fee refusal is the I6 fallback).
func TestInsufficientFeeAboveTheCapIsRejected(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}, results: []BroadcastResult{
		{Code: CodeInsufficientFee, Log: "insufficient fees; got: 250uusdc required: 9000uusdc: insufficient fee"},
	}}
	obs, err := feeBroadcaster(rpc, signer, "0.001").Submit(context.Background(), feeRequest(t, MsgDeclareModelSupport, 5000))
	if err != nil || !obs.Rejected || len(rpc.broadcasts) != 1 {
		t.Fatalf("Submit = %+v, %v (broadcasts %d); want one rejected broadcast", obs, err, len(rpc.broadcasts))
	}
}

// Gas that the cap cannot pay at tx.gas_price is an error naming both, not a doomed broadcast.
func TestFeeAboveTheCapIsAnError(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}, used: 2_000_000}
	_, err := feeBroadcaster(rpc, signer, "0.005").Submit(context.Background(), feeRequest(t, MsgSubmitVerifyResult, 5000))
	if err == nil || !strings.Contains(err.Error(), "fee cap exceeded") {
		t.Fatalf("Submit = %v, want fee cap exceeded", err)
	}
	if len(rpc.broadcasts) != 0 {
		t.Fatal("a transaction whose fee exceeds the cap was broadcast")
	}
}
