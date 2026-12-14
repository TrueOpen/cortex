package txclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// simulatingRPC is scriptedRPC that also simulates: every signed transaction uses `used` gas.
type simulatingRPC struct {
	*scriptedRPC
	used      uint64
	simulated int
}

func (r *simulatingRPC) Simulate(context.Context, []byte) (uint64, error) {
	r.simulated++
	return r.used, nil
}

func submitWithSimulation(t *testing.T, kind Kind, used uint64) (*recordingSigner, *simulatingRPC) {
	t.Helper()
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7},
		results: []BroadcastResult{{Code: CodeOK, TxHash: "0xaccepted"}}}, used: used}
	b := NewBroadcaster(BroadcasterConfig{
		ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 500, FeeDenom: "uctx", GasLimit: 250000,
		Signer: signer, RPC: rpc, Confirmer: confirmAlways(),
	})
	if _, err := b.Submit(context.Background(), Request{
		TaskID: "task-1", Kind: kind, Payload: validPayload(t, kind), GasPayer: "cortex1operator",
		FeeCap: Coin{Amount: 250, Denom: "uctx"}, MaterialDigest: digest("material-1"),
	}); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	return signer, rpc
}

// D9 / PC: a fixed tx.gas_limit (250,000) ran a panel's last reveal and a Verifier's closing
// result out of gas. A transaction is now signed with its simulated gas with margin (and, for a
// kind whose last copy in a block closes a round, the reserve); since I3 also when that is below
// the limit, which only applies to a transaction that cannot be simulated.
func TestBroadcasterSignsWithTheSimulatedGas(t *testing.T) {
	signer, rpc := submitWithSimulation(t, MsgDeclareModelSupport, 300_000)
	if rpc.simulated != 1 || len(rpc.broadcasts) != 1 {
		t.Fatalf("simulated %d, broadcast %d; want 1 and 1", rpc.simulated, len(rpc.broadcasts))
	}
	last := signer.requests[len(signer.requests)-1]
	if want := uint64(300_000*13/10 + 20_000); last.GasLimit != want {
		t.Fatalf("broadcast gas = %d, want %d", last.GasLimit, want)
	}

	signer, _ = submitWithSimulation(t, MsgDeclareModelSupport, 100_000)
	if got, want := signer.requests[len(signer.requests)-1].GasLimit, uint64(100_000*13/10+20_000); got != want {
		t.Fatalf("gas with a small simulation = %d, want the simulated %d (not the configured 250000)", got, want)
	}
}

func TestBroadcasterReservesTheClosingPathOfAVerifyResult(t *testing.T) {
	signer, _ := submitWithSimulation(t, MsgSubmitVerifyResult, 169_460)
	got := signer.requests[len(signer.requests)-1].GasLimit
	if want := uint64((169_460+1_200_000)*13/10 + 20_000); got != want {
		t.Fatalf("verify result gas = %d, want %d", got, want)
	}
	if got < 1_359_629 {
		t.Fatalf("verify result gas %d is below the measured V1 panel closing path 1359629", got)
	}
	// I3: a V1 panel reveal simulated at about 97,000 (not closing) used up to 1,359,629 when it
	// closed the panel; a closing reference verdict 1,195,991.
	signer, _ = submitWithSimulation(t, MsgSubmitVerifyResult, 97_524)
	if got := signer.requests[len(signer.requests)-1].GasLimit; got < 1_359_629 {
		t.Fatalf("V1 panel reveal gas %d is below the measured closing path 1359629", got)
	}
	if reserve := unsimulatedGasReserve(MsgSubmitReferenceVerdict); (97_524+reserve)*13/10+20_000 < 1_195_991 {
		t.Fatalf("reference verdict reserve %d is below the measured closing path 1195991", reserve)
	}
}

func TestCosmosHTTPSimulate(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cosmos/tx/v1beta1/simulate" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var body struct {
			TxBytes string `json:"tx_bytes"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if raw, _ := base64.StdEncoding.DecodeString(body.TxBytes); string(raw) != "tx" {
			http.Error(w, "bad tx", http.StatusBadRequest)
			return
		}
		_, _ = w.Write([]byte(`{"gas_info":{"gas_wanted":"0","gas_used":"251394"},"result":{}}`))
	}))
	defer server.Close()
	c := NewCosmosHTTPClient(CosmosHTTPConfig{Endpoint: server.URL})
	used, err := c.Simulate(context.Background(), []byte("tx"))
	if err != nil || used != 251394 {
		t.Fatalf("Simulate = %d, %v", used, err)
	}
	if _, err := c.Simulate(context.Background(), []byte("other")); err == nil {
		t.Fatal("a refused simulation is an error")
	}
}
