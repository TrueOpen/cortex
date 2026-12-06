package modelservice

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// authRecordingVLLM answers /v1/models only for want, the way vLLM started
// with --api-key does, and records the Authorization header it saw.
func authRecordingVLLM(t *testing.T, want string) (*httptest.Server, func() string) {
	t.Helper()
	var mu sync.Mutex
	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			writeVLLMMetrics(w, 0, 0)
			return
		}
		mu.Lock()
		seen = r.Header.Get("Authorization")
		mu.Unlock()
		if r.Header.Get("Authorization") != want {
			http.Error(w, `{"error":"Unauthorized"}`, http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]any{{"id": "m", "object": "model"}}})
	}))
	t.Cleanup(srv.Close)
	return srv, func() string { mu.Lock(); defer mu.Unlock(); return seen }
}

func TestLocalServiceSendsTheConfiguredAPIKey(t *testing.T) {
	for _, tc := range []struct {
		name string
		set  *string
		want string
	}{
		{name: "unset sends the vLLM placeholder", want: "Bearer EMPTY"},
		{name: "configured key, surrounding whitespace dropped", set: ptr("  sk-engine\n"), want: "Bearer sk-engine"},
		{name: "empty key restores the placeholder", set: ptr(""), want: "Bearer EMPTY"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, seen := authRecordingVLLM(t, tc.want)
			s := NewLocalService(srv.URL, "", 4, time.Second, time.Second)
			if tc.set != nil {
				s.SetAPIKey(*tc.set)
			}
			if _, err := s.ListCapabilities(context.Background(), ListCapabilitiesRequest{}); err != nil {
				t.Fatalf("ListCapabilities() error = %v (engine saw %q)", err, seen())
			}
			if got := seen(); got != tc.want {
				t.Fatalf("Authorization = %q, want %q", got, tc.want)
			}
		})
	}
}

func ptr(s string) *string { return &s }
