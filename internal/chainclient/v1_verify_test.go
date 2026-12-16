package chainclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestUnknownQueryPathIsRecognised(t *testing.T) {
	err := fmt.Errorf("Keeper /task.v1.Query/TaskBillingAttestation ABCI query failed (codespace \"sdk\" code 6): unknown query path: unknown request")
	if !IsUnknownQueryPath(err) {
		t.Fatal("the package B node's answer must read as an unknown query path")
	}
	if IsUnknownQueryPath(errors.New("connection refused")) || IsUnknownQueryPath(nil) {
		t.Fatal("other errors are not")
	}
}

func TestKeeperBlockTimeReadsHeaderAndBlockFallback(t *testing.T) {
	t80 := time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC)
	t100 := t80.Add(23 * time.Second) // 20 blocks * 1.15s/block

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		h := r.URL.Query().Get("height")
		switch {
		case r.URL.Path == "/header" && h == "100":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"header":{"height":"100","time":%q}}}`, t100.Format(time.RFC3339Nano))
		case r.URL.Path == "/header" && h == "80":
			w.WriteHeader(http.StatusNotFound)
		case r.URL.Path == "/block" && h == "80":
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"block":{"header":{"height":"80","time":%q}}}}`, t80.Format(time.RFC3339Nano))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client := NewKeeperABCIClient(srv.URL)
	got100, err := client.BlockTime(context.Background(), 100)
	if err != nil || !got100.Equal(t100) {
		t.Fatalf("BlockTime(100) = %v, %v; want %v", got100, err, t100)
	}
	got80, err := client.BlockTime(context.Background(), 80)
	if err != nil || !got80.Equal(t80) {
		t.Fatalf("BlockTime(80) fallback = %v, %v; want %v", got80, err, t80)
	}
	if _, err := client.BlockTime(context.Background(), 0); err == nil {
		t.Fatal("expected height 0 to fail")
	}
}
