package modelservice

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// flakyDetokenizeEngine answers /tokenize and /detokenize like detokenizeStub's
// marker scheme, but the first `fail` /detokenize calls either hang past the
// probe timeout (hang) or answer 503.
func flakyDetokenizeEngine(t *testing.T, fail int32, hang bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tokenize":
			var req struct {
				Prompt string `json:"prompt"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			ids := make([]int, len(req.Prompt))
			for i := 0; i < len(req.Prompt); i++ {
				ids[i] = detokenizeMarkerBase + int(req.Prompt[i])
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"tokens": ids, "count": len(ids)})
		case "/detokenize":
			n := calls.Add(1)
			if n <= fail {
				if hang {
					select {
					case <-r.Context().Done():
					case <-time.After(2 * time.Second):
					}
					return
				}
				http.Error(w, "engine busy", http.StatusServiceUnavailable)
				return
			}
			var req struct {
				Tokens []int `json:"tokens"`
			}
			_ = json.NewDecoder(r.Body).Decode(&req)
			raw := make([]byte, len(req.Tokens))
			for i, id := range req.Tokens {
				raw[i] = byte(id - detokenizeMarkerBase)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"prompt": string(raw)})
		default:
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &calls
}

func markerIDs(s string) []int {
	ids := make([]int, len(s))
	for i := 0; i < len(s); i++ {
		ids[i] = detokenizeMarkerBase + int(s[i])
	}
	return ids
}

// One /detokenize that times out (or fails) no longer fails the decode: it is
// tried again, and the answer of the next try is used.
func TestDetokenizeIDsRetriesAFailedCall(t *testing.T) {
	for _, hang := range []bool{true, false} {
		srv, calls := flakyDetokenizeEngine(t, 2, hang)
		svc := newBoundLocalService(srv.URL, "local-svc", 4, 0, 100*time.Millisecond)
		svc.mu.Lock()
		svc.detokenizeCalibrated = map[string]bool{"Qwen/Qwen3-8B": true}
		svc.mu.Unlock()
		got, err := svc.detokenizeIDs(context.Background(), "Qwen/Qwen3-8B", markerIDs("hello"))
		if err != nil {
			t.Fatalf("hang=%v: detokenizeIDs() error = %v, want success on the third try", hang, err)
		}
		if string(got) != "hello" {
			t.Fatalf("hang=%v: decoded %q", hang, got)
		}
		if n := calls.Load(); n != 3 {
			t.Fatalf("hang=%v: /detokenize called %d times, want 3", hang, n)
		}
	}
}

// The tries are bounded: an engine that keeps failing fails the decode after
// detokenizeAttempts calls, with an error that says so.
func TestDetokenizeIDsGivesUpAfterTheLastTry(t *testing.T) {
	srv, calls := flakyDetokenizeEngine(t, 100, false)
	svc := newBoundLocalService(srv.URL, "local-svc", 4, 0, 100*time.Millisecond)
	svc.mu.Lock()
	svc.detokenizeCalibrated = map[string]bool{"Qwen/Qwen3-8B": true}
	svc.mu.Unlock()
	if _, err := svc.detokenizeIDs(context.Background(), "Qwen/Qwen3-8B", markerIDs("hi")); err == nil {
		t.Fatal("detokenizeIDs() succeeded against an engine that always fails")
	}
	if n := calls.Load(); n != detokenizeAttempts {
		t.Fatalf("/detokenize called %d times, want %d", n, detokenizeAttempts)
	}
}

// A cancelled caller is not retried for.
func TestDetokenizeIDsStopsWhenTheCallerIsDone(t *testing.T) {
	srv, calls := flakyDetokenizeEngine(t, 100, true)
	svc := newBoundLocalService(srv.URL, "local-svc", 4, 0, time.Second)
	svc.mu.Lock()
	svc.detokenizeCalibrated = map[string]bool{"Qwen/Qwen3-8B": true}
	svc.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := svc.detokenizeIDs(ctx, "Qwen/Qwen3-8B", markerIDs("hi")); err == nil {
		t.Fatal("detokenizeIDs() succeeded after the caller's deadline")
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("/detokenize called %d times after the caller gave up, want 1", n)
	}
}

// The calibration round trip is retried the same way.
func TestDetokenizeCalibrationRetriesAFailedCall(t *testing.T) {
	srv, calls := flakyDetokenizeEngine(t, 1, false)
	svc := newBoundLocalService(srv.URL, "local-svc", 4, 0, 100*time.Millisecond)
	if err := svc.calibrateDetokenize(context.Background(), "Qwen/Qwen3-8B"); err != nil {
		t.Fatalf("calibrateDetokenize() error = %v, want success on the second try", err)
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("/detokenize called %d times, want 2", n)
	}
}
