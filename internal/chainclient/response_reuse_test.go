package chainclient

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A large response is sent in chunks: its EOF comes after the JSON value. Both
// RPC readers must still leave the connection reusable.
func TestLargeResponsesReuseTheConnection(t *testing.T) {
	var conns atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		body, _ := json.Marshal(map[string]string{"result": strings.Repeat("a", 100_000)})
		_, _ = w.Write(body)
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	keeper := NewKeeperABCIClientWithTransport(server.URL, transport)
	comet := NewCometEventClient(CometEventClientConfig{RPCURL: server.URL, HTTPClient: &http.Client{Transport: transport}})
	for name, get := range map[string]func() error{
		"keeper": func() error {
			var out map[string]string
			return keeper.getRPC(context.Background(), "/abci_query", nil, &out)
		},
		"comet": func() error {
			var out map[string]string
			return comet.get(context.Background(), "/block_results", nil, &out)
		},
	} {
		transport.CloseIdleConnections()
		conns.Store(0)
		for range 10 {
			if err := get(); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if got := conns.Load(); got != 1 {
			t.Errorf("%s: 10 requests opened %d connections, want 1", name, got)
		}
	}
}
