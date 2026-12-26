package txclient

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const unfundedAddress = "trueopen1service"

func accountServer(t *testing.T, status int, body string, calls *int) *CosmosHTTPClient {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		*calls++
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(server.Close)
	return NewCosmosHTTPClient(CosmosHTTPConfig{Endpoint: server.URL})
}

func TestCosmosHTTPNamesAnAddressWithoutAnAccount(t *testing.T) {
	calls := 0
	client := accountServer(t, http.StatusNotFound,
		`{"code":5,"message":"rpc error: code = NotFound desc = account trueopen1service not found: key not found","details":[]}`, &calls)
	_, err := client.Account(context.Background(), unfundedAddress)
	var missing *AccountMissingError
	if !errors.As(err, &missing) || missing.Address != unfundedAddress {
		t.Fatalf("Account() error = %v, want AccountMissingError", err)
	}
	if !strings.Contains(err.Error(), "send any amount of coins to "+unfundedAddress) {
		t.Fatalf("the error does not say what to do: %v", err)
	}
	if retryableDependencyError(err) {
		t.Fatal("a missing account became retryable")
	}
}

// Every other failed read stays a failed read: it must not send anyone off to fund an address
// that has an account.
func TestCosmosHTTPDoesNotTakeOtherFailuresForAMissingAccount(t *testing.T) {
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"wrong path":        {http.StatusNotFound, `{"code":5,"message":"Not Found","details":[]}`},
		"proxy page":        {http.StatusNotFound, `<html>404 page not found</html>`},
		"empty 404":         {http.StatusNotFound, ``},
		"another address":   {http.StatusNotFound, `{"code":5,"message":"account trueopen1other not found"}`},
		"unimplemented":     {http.StatusNotImplemented, `{"code":12,"message":"account trueopen1service not found"}`},
		"server failure":    {http.StatusServiceUnavailable, `{"code":5,"message":"account trueopen1service not found"}`},
		"too many requests": {http.StatusTooManyRequests, ``},
	} {
		t.Run(name, func(t *testing.T) {
			calls := 0
			_, err := accountServer(t, tc.status, tc.body, &calls).Account(context.Background(), unfundedAddress)
			var missing *AccountMissingError
			if err == nil || errors.As(err, &missing) {
				t.Fatalf("Account() error = %v", err)
			}
		})
	}
}

func TestSubmitReportsAMissingAccountOnceAndStillFailsAtOnce(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(previous) })

	calls := 0
	client := accountServer(t, http.StatusNotFound, `{"code":5,"message":"account trueopen1service not found"}`, &calls)
	req := pendingCommitRequest(t)
	b := NewBroadcaster(BroadcasterConfig{ChainID: "chain-1", GasPayer: unfundedAddress, MaxFeeAmount: 10, FeeDenom: "utrueopen",
		GasLimit: 200000, MaxAttempts: 3, PollAttempts: 1, PollInterval: time.Nanosecond,
		Signer: &recordingSigner{address: unfundedAddress, signedTx: []byte("signed")}, RPC: client, Confirmer: confirmAlways()})
	for range 2 {
		_, err := b.Submit(context.Background(), req)
		var missing *AccountMissingError
		if !errors.As(err, &missing) {
			t.Fatalf("Submit() error = %v", err)
		}
	}
	if calls != 2 {
		t.Fatalf("%d account reads, want one per Submit", calls)
	}
	out := logs.String()
	if strings.Count(out, "alert="+AlertSignerAccountMissing) != 1 || !strings.Contains(out, "address="+unfundedAddress) {
		t.Fatalf("want one alert naming the address, got: %s", out)
	}
	if !b.missingAccount.due(unfundedAddress, time.Now().Add(missingAccountAlertInterval)) {
		t.Fatal("the alert is not repeated after the interval")
	}
}
