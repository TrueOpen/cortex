package txclient

import (
	"context"
	"math/big"
	"testing"
)

// I6 (product decision 2026-12-15): the V1 protocol kinds of a Worker and a Verifier.
func TestI6ProtocolFeeExemptKinds(t *testing.T) {
	for _, kind := range []Kind{MsgSubmitSignedMaterialReceipt, MsgSubmitInferReceipt, MsgSubmitVerifyCommit,
		MsgSubmitVerifyResult, MsgSubmitReferenceVerdict, MsgReportDataUnavailable} {
		if !ProtocolFeeExempt(kind) {
			t.Fatalf("%s is not exempt", kind)
		}
	}
	for _, kind := range []Kind{MsgDeclareModelSupport, MsgBatchConfirmModelSupport, MsgWithdrawModelSupport,
		MsgClaimDispatchCompensation, MsgChallengeDispatchOmission, MsgReportDispatchRosterUnavailable,
		MsgSettleTask, MsgSweepDeadline, MsgSubmitAnchorOpening, MsgSwitchServiceRoleLock, MsgSetVerifierCapacity,
		MsgDeclareOperatorEnvClass} {
		if ProtocolFeeExempt(kind) {
			t.Fatalf("%s is exempt", kind)
		}
	}
}

// At a price above 0 a protocol transaction is signed with no fee (before and after its gas is
// sized from the simulation) and observed with fee 0; an ordinary one pays ceil(gas × price).
func TestI6ProtocolTransactionsCarryNoFee(t *testing.T) {
	for _, kind := range []Kind{MsgSubmitVerifyCommit, MsgSubmitVerifyResult} {
		signer, rpc, obs := pricedSubmit(t, kind, 150_000, "0.005", "", 1_000_000)
		// The first signing, at tx.gas_limit 2,000,000 (over the exempt bound), only feeds the
		// simulation; the transaction broadcast is the one signed with its simulated gas.
		if r := signer.requests[len(signer.requests)-1]; r.Fee.Amount != 0 || r.Fee.Denom != "uusdc" {
			t.Fatalf("%s: broadcast transaction carries fee %+v, want none", kind, r.Fee)
		}
		if obs.Fee.Amount != 0 || len(rpc.broadcasts) != 1 {
			t.Fatalf("%s: observed fee %d, %d broadcasts", kind, obs.Fee.Amount, len(rpc.broadcasts))
		}
		if last := signer.requests[len(signer.requests)-1]; last.GasLimit != (150_000+requestGasReserve(feeRequest(t, kind, 1)))*13/10+20_000 {
			t.Fatalf("%s: gas %d is not the simulated gas with margin and reserve", kind, last.GasLimit)
		}
	}
	signer, _, obs := pricedSubmit(t, MsgDeclareModelSupport, 150_000, "0.005", "", 1_000_000)
	last := signer.requests[len(signer.requests)-1]
	if want := (last.GasLimit*5 + 999) / 1000; last.Fee.Amount != want || obs.Fee.Amount != want {
		t.Fatalf("ordinary tx: fee %d (observed %d), want ceil(%d × 0.005) = %d", last.Fee.Amount, obs.Fee.Amount, last.GasLimit, want)
	}
}

// A zero-fee protocol transaction the chain refuses for its fee (insufficient fee, 13) is signed
// again paying ceil(gas × price) — or what the node asked for — within the cap, and lands.
func TestI6RefusedZeroFeeFallsBackToPaying(t *testing.T) {
	for _, tc := range []struct {
		name, log string
		want      func(gas uint64) uint64
	}{
		{"node names its fee", "insufficient fees; got:  required: 1500uusdc: insufficient fee", func(gas uint64) uint64 { return max((gas*5+999)/1000, 1500) }},
		{"no amount in the log", "insufficient fee", func(gas uint64) uint64 { return (gas*5 + 999) / 1000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
			rpc := &pricedRPC{simulatingRPC: &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
				results: []BroadcastResult{{Code: CodeInsufficientFee, Log: tc.log}, {Code: CodeOK, TxHash: "0xpaid"}}}, used: 150_000},
				price: big.NewRat(1, 200), known: true}
			b := NewBroadcaster(BroadcasterConfig{ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000,
				FeeDenom: "uusdc", GasLimit: 400_000, Signer: signer, RPC: rpc, Confirmer: confirmAlways()})
			obs, err := b.Submit(context.Background(), feeRequest(t, MsgSubmitVerifyResult, 1_000_000))
			if err != nil || obs.Rejected {
				t.Fatalf("Submit = %+v, %v", obs, err)
			}
			if len(rpc.broadcasts) != 2 {
				t.Fatalf("broadcasts = %d, want the refused zero-fee one and the paying one", len(rpc.broadcasts))
			}
			last := signer.requests[len(signer.requests)-1]
			if want := tc.want(last.GasLimit); last.Fee.Amount != want || obs.Fee.Amount != want {
				t.Fatalf("fallback fee %d (observed %d) for %d gas, want %d", last.Fee.Amount, obs.Fee.Amount, last.GasLimit, want)
			}
		})
	}
}

// No price (0 or unknown): nothing changes, the fee is 0 and nothing falls back.
func TestI6NothingChangesAtPriceZero(t *testing.T) {
	signer, rpc, obs := pricedSubmit(t, MsgSubmitVerifyResult, 150_000, "0", "", 1_000_000)
	if obs.Fee.Amount != 0 || len(rpc.broadcasts) != 1 || signer.requests[len(signer.requests)-1].Fee.Amount != 0 {
		t.Fatalf("fee %d, broadcasts %d", obs.Fee.Amount, len(rpc.broadcasts))
	}
}

// A protocol transaction whose gas is above the chain's exempt bound pays from the start.
func TestI6ProtocolTransactionOverTheExemptGasPays(t *testing.T) {
	signer, _, obs := pricedSubmit(t, MsgSubmitVerifyResult, 900_000, "0.005", "", 1_000_000)
	last := signer.requests[len(signer.requests)-1]
	if last.GasLimit <= ProtocolFeeExemptMaxGas {
		t.Fatalf("gas %d is not above the exempt bound", last.GasLimit)
	}
	if want := (last.GasLimit*5 + 999) / 1000; last.Fee.Amount != want || obs.Fee.Amount != want {
		t.Fatalf("fee %d, want %d", last.Fee.Amount, want)
	}
}
