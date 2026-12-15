package txclient

import (
	"context"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// pricedRPC simulates every transaction at `used` gas and reports the chain's minimum gas price.
type pricedRPC struct {
	*simulatingRPC
	price *big.Rat
	known bool
}

func (r *pricedRPC) ChainGasPrice(context.Context, string) (*big.Rat, bool) { return r.price, r.known }

func pricedSubmit(t *testing.T, kind Kind, used uint64, chainPrice, configured string, capAmount uint64) (*recordingSigner, *pricedRPC, Observation) {
	t.Helper()
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &pricedRPC{simulatingRPC: &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}, used: used}}
	if chainPrice != "" {
		rpc.price, _ = new(big.Rat).SetString(chainPrice)
		rpc.known = true
	}
	var gp *big.Rat
	if configured != "" {
		gp, _ = new(big.Rat).SetString(configured)
	}
	b := NewBroadcaster(BroadcasterConfig{
		ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000, FeeDenom: "uusdc", GasLimit: 2_000_000,
		GasPrice: gp, Signer: signer, RPC: rpc, Confirmer: confirmAlways(),
	})
	obs, err := b.Submit(context.Background(), feeRequest(t, kind, capAmount))
	if err != nil {
		t.Fatalf("Submit: %v", err)
	}
	return signer, rpc, obs
}

// I3 item 2: on a chain whose minimum gas price is 0 a V1 transaction pays 0, not the 1,000,000
// cap, and is signed with its simulated gas, not the 2,000,000 tx.gas_limit.
func TestI3ChainPriceZeroPaysNothing(t *testing.T) {
	for _, kind := range []Kind{MsgSubmitVerifyResult, MsgSubmitVerifyCommit, MsgDeclareModelSupport} {
		signer, _, obs := pricedSubmit(t, kind, 150_000, "0", "", 1_000_000)
		last := signer.requests[len(signer.requests)-1]
		if last.Fee.Amount != 0 || obs.Fee.Amount != 0 {
			t.Fatalf("%s: fee %d (observed %d), want 0", kind, last.Fee.Amount, obs.Fee.Amount)
		}
		if want := (150_000+unsimulatedGasReserve(kind, validPayload(t, kind)))*13/10 + 20_000; last.GasLimit != want {
			t.Fatalf("%s: gas %d, want the simulated %d", kind, last.GasLimit, want)
		}
	}
}

// The fee is gas × the chain's price rounded up, read from the node; the cap only bounds it.
func TestI3FeeIsGasTimesTheChainPrice(t *testing.T) {
	// I6: a verify result now carries no fee (a V1 protocol transaction); model support pays.
	signer, _, obs := pricedSubmit(t, MsgSubmitVerifyResult, 169_460, "0.0025", "", 1_000_000)
	last := signer.requests[len(signer.requests)-1]
	if last.Fee.Amount != 0 || obs.Fee.Amount != 0 {
		t.Fatalf("verify result fee %d (observed %d), want none", last.Fee.Amount, obs.Fee.Amount)
	}
	if last.GasLimit != (169_460+200_000)*13/10+20_000 {
		t.Fatalf("gas %d is not the simulated gas with margin and reserve", last.GasLimit)
	}
	signer, _, obs = pricedSubmit(t, MsgDeclareModelSupport, 169_460, "0.0025", "", 1_000_000)
	last = signer.requests[len(signer.requests)-1]
	want := (last.GasLimit*25 + 9999) / 10000
	if last.Fee.Amount != want || obs.Fee.Amount != want {
		t.Fatalf("fee %d (observed %d) for %d gas, want gas × 0.0025 = %d", last.Fee.Amount, obs.Fee.Amount, last.GasLimit, want)
	}
	if last.GasLimit != 169_460*13/10+20_000 {
		t.Fatalf("gas %d is not the simulated gas with margin", last.GasLimit)
	}
}

// tx.gas_price is a floor: the larger of it and the chain's price is paid.
func TestI3ConfiguredPriceIsAFloor(t *testing.T) {
	signer, _, _ := pricedSubmit(t, MsgDeclareModelSupport, 100_000, "0.001", "0.002", 1_000_000)
	last := signer.requests[len(signer.requests)-1]
	if want := (last.GasLimit*2 + 999) / 1000; last.Fee.Amount != want {
		t.Fatalf("fee %d, want gas × 0.002 = %d", last.Fee.Amount, want)
	}
	signer, _, _ = pricedSubmit(t, MsgDeclareModelSupport, 100_000, "0.003", "0.002", 1_000_000)
	last = signer.requests[len(signer.requests)-1]
	if want := (last.GasLimit*3 + 999) / 1000; last.Fee.Amount != want {
		t.Fatalf("fee %d, want gas × 0.003 (the chain's higher price) = %d", last.Fee.Amount, want)
	}
}

// A node that cannot be simulated signs with tx.gas_limit, and still pays gas × price.
func TestI3UnsimulatedPaysTheConfiguredGasTimesPrice(t *testing.T) {
	signer := &recordingSigner{address: "cortex1operator", signedTx: []byte("signed-tx")}
	rpc := &pricedRPC{simulatingRPC: &simulatingRPC{scriptedRPC: &scriptedRPC{account: Account{Address: "cortex1operator", Sequence: 7}}}, price: big.NewRat(1, 1000), known: true}
	b := NewBroadcaster(BroadcasterConfig{
		ChainID: "trueopen-devnet-1", GasPayer: "cortex1operator", MaxFeeAmount: 1_000_000, FeeDenom: "uusdc", GasLimit: 400_000,
		Signer: signer, RPC: rpc, Confirmer: confirmAlways(),
	})
	if _, err := b.Submit(context.Background(), feeRequest(t, MsgDeclareModelSupport, 1_000_000)); err != nil {
		t.Fatalf("Submit: %v", err)
	}
	last := signer.requests[len(signer.requests)-1]
	if last.GasLimit != 400_000 || last.Fee.Amount != 400 {
		t.Fatalf("gas %d fee %d, want 400000 and 400", last.GasLimit, last.Fee.Amount)
	}
}

func TestI3ParseMinGasPrices(t *testing.T) {
	for raw, want := range map[string]string{"": "0", "0uusdc": "0", "0.005uusdc": "1/200", "0.1stake,0.0025uusdc": "1/400", "1stake": "0"} {
		prices, err := ParseMinGasPrices(raw)
		if err != nil {
			t.Fatalf("%q: %v", raw, err)
		}
		got := new(big.Rat)
		if p, ok := prices["uusdc"]; ok {
			got = p
		}
		if got.RatString() != want {
			t.Fatalf("%q: uusdc price %s, want %s", raw, got.RatString(), want)
		}
	}
	for _, bad := range []string{"uusdc", "0.uusdc", ".5uusdc", "-1uusdc"} {
		if _, err := ParseMinGasPrices(bad); err == nil {
			t.Fatalf("%q parsed", bad)
		}
	}
}

// The REST client reads /cosmos/base/node/v1beta1/config once and keeps it for a minute.
func TestI3CosmosHTTPChainGasPrice(t *testing.T) {
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cosmos/base/node/v1beta1/config" || r.Method != http.MethodGet {
			http.NotFound(w, r)
			return
		}
		reads.Add(1)
		_, _ = w.Write([]byte(`{"minimum_gas_price":"0.002500000000000000uusdc","pruning_keep_recent":"0","pruning_interval":"0","halt_height":"0"}`))
	}))
	defer server.Close()
	c := NewCosmosHTTPClient(CosmosHTTPConfig{Endpoint: server.URL})
	for i := 0; i < 3; i++ {
		price, known := c.ChainGasPrice(context.Background(), "uusdc")
		if !known || price.RatString() != "1/400" {
			t.Fatalf("price %v known %v", price, known)
		}
	}
	if price, known := c.ChainGasPrice(context.Background(), "stake"); !known || price.Sign() != 0 {
		t.Fatalf("a denom without a price: %v %v", price, known)
	}
	if reads.Load() != 1 {
		t.Fatalf("config read %d times, want 1", reads.Load())
	}

	down := NewCosmosHTTPClient(CosmosHTTPConfig{Endpoint: "http://127.0.0.1:1"})
	if _, known := down.ChainGasPrice(context.Background(), "uusdc"); known {
		t.Fatal("an unreachable node's price is known")
	}
}
