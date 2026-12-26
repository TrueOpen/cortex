package txclient

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/nodeswitch"
)

// serve answers the requests of CosmosHTTPClient and of nodeswitch as a chain node does.
func (n *mempoolNode) serve(t *testing.T) *httptest.Server {
	answer := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		height, _ := n.CommittedHeight(r.Context())
		switch path := r.URL.Path; {
		case path == "/abci_info":
			fmt.Fprintf(w, `{"result":{"response":{"last_block_height":"%d"}}}`, height)
		case path == "/status":
			fmt.Fprint(w, `{"result":{"node_info":{"network":"chain-1","other":{"tx_index":"on"}}}}`)
		case strings.HasPrefix(path, "/cosmos/auth/v1beta1/accounts/"):
			a, _ := n.Account(r.Context(), "")
			answer(w, map[string]any{"account": map[string]any{"address": a.Address, "account_number": fmt.Sprint(a.AccountNumber), "sequence": fmt.Sprint(a.Sequence)}})
		case path == "/cosmos/tx/v1beta1/txs":
			var in struct {
				TxBytes string `json:"tx_bytes"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			tx, _ := base64.StdEncoding.DecodeString(in.TxBytes)
			res, err := n.BroadcastTx(r.Context(), tx)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadGateway)
				return
			}
			answer(w, map[string]any{"tx_response": map[string]any{"height": "0", "code": res.Code, "txhash": res.TxHash, "raw_log": res.Log}})
		case strings.HasPrefix(path, "/cosmos/tx/v1beta1/txs/"):
			res, err := n.Tx(r.Context(), strings.TrimPrefix(path, "/cosmos/tx/v1beta1/txs/"))
			if err != nil {
				http.NotFound(w, r)
				return
			}
			answer(w, map[string]any{"tx_response": map[string]any{"height": fmt.Sprint(res.Height), "code": res.Code, "txhash": res.TxHash, "raw_log": res.Log}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// The process changes to its other chain node (nodeswitch) while several transactions are in the
// first one's mempool only. That node goes away with them: each is taken by the other node with
// the bytes it has, a message sent after the change goes behind them, and every one is in the
// chain once.
func TestTransactionsInFlightWhenTheChainNodeChanges(t *testing.T) {
	first, second, shared := newMempoolNode(5), newMempoolNode(5), NewAccountSequences()
	a, b := first.serve(t), second.serve(t)
	nodes, err := nodeswitch.New(nodeswitch.Config{ChainID: "chain-1", MaxLag: 15, Interval: 5 * time.Millisecond,
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Nodes:  []nodeswitch.Node{{RPC: a.URL, REST: a.URL}, {RPC: b.URL, REST: b.URL}}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); _ = nodes.Run(ctx) }()
	defer func() { cancel(); <-done }()

	rpc := NewCosmosHTTPClient(CosmosHTTPConfig{Endpoint: a.URL, Transport: nodes})
	send := func(task string) chan sent {
		req := pendingCommitRequest(t)
		req.TaskID, req.DeadlineHeight = task, 10_000
		out := make(chan sent, 1)
		go func() {
			obs, err := NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: "cortex1operator", MaxFeeAmount: 10, FeeDenom: "utrueopen",
				GasLimit: 200000, MaxAttempts: 3, PollAttempts: manyPolls, PollInterval: 2 * time.Millisecond, Signer: first, RPC: rpc,
				Heights: second, Confirmer: confirmAlways(), Sequences: shared}).Submit(context.Background(), req)
			out <- sent{obs, err}
		}()
		return out
	}
	var outs []chan sent
	for i := range 3 {
		outs = append(outs, send(fmt.Sprintf("task-%d", i)))
	}
	account := shared.of("cortex1operator")
	first.until(t, "three waiting for a block", func() bool {
		account.mu.Lock()
		defer account.mu.Unlock()
		return len(account.waiting) == 3
	})
	a.CloseClientConnections()
	a.Close()
	defer second.run()()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(time.Millisecond) {
		if state, _ := nodes.State(); state[1].InUse {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the chain node does not change")
		}
	}
	outs = append(outs, send("after"))
	for _, out := range outs {
		select {
		case r := <-out:
			if r.err != nil || !r.obs.Accepted {
				t.Errorf("Submit = %+v, %v; want it accepted", r.obs, r.err)
			}
		case <-time.After(20 * time.Second):
			t.Fatal("Submit does not end")
		}
	}
	second.with(func() {
		if len(second.landed) != 4 || second.landed[3] != "after" || second.committed != 9 {
			t.Errorf("landed %v at sequence %d, want the three and the one after, and 9", second.landed, second.committed)
		}
	})
	first.with(func() {
		for seq, by := range first.signed {
			if seq < 8 && len(by) != 1 {
				t.Errorf("sequence %d signed for %v, want one signature", seq, by)
			}
		}
	})
}
