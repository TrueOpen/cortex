package daemon

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/txclient/txclienttest"
)

func writeKeyFile(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "vllm-api-key")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestReadModelAPIKey(t *testing.T) {
	if key, err := readModelAPIKey(writeKeyFile(t, "  sk-engine\n")); err != nil || key != "sk-engine" {
		t.Fatalf("readModelAPIKey() = %q, %v; want sk-engine", key, err)
	}
	for name, content := range map[string]string{"empty": " \n", "two lines": "sk-a\nsk-b\n", "two words": "sk-a sk-b"} {
		t.Run(name, func(t *testing.T) {
			_, err := readModelAPIKey(writeKeyFile(t, content))
			if err == nil {
				t.Fatalf("readModelAPIKey(%q) accepted it", content)
			}
			if strings.Contains(err.Error(), "sk-") {
				t.Fatalf("error %q leaks the file content", err)
			}
		})
	}
	if _, err := readModelAPIKey(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("a missing key file was accepted")
	}
}

// An engine started with --api-key refuses every request without the key, so
// a node whose configured key file cannot be read must not start at all.
func TestBuildDependenciesRefusesAnUnreadableModelAPIKeyFile(t *testing.T) {
	cfg := realConfig()
	cfg.ModelManagement.Transport = "local"
	cfg.ModelManagement.MaxConcurrency = 4
	cfg.ModelManagement.APIKeyFile = filepath.Join(t.TempDir(), "missing")
	_, err := BuildDependencies(cfg, DependencyOptions{Keeper: &daemonKeeperProfileResolverStub{}, TxClient: txclienttest.NewFake()})
	if err == nil || !strings.Contains(err.Error(), "model_management.api_key_file") {
		t.Fatalf("BuildDependencies() error = %v, want a model_management.api_key_file refusal", err)
	}
}

// The configured key reaches the engine: from the file through
// BuildDependencies to the Authorization header of a model-service request.
func TestBuildDependenciesSendsTheModelAPIKeyFromItsFile(t *testing.T) {
	var mu sync.Mutex
	var seen string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/metrics" {
			_, _ = w.Write([]byte("vllm:num_requests_running 0\nvllm:num_requests_waiting 0\n"))
			return
		}
		mu.Lock()
		seen = r.Header.Get("Authorization")
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": []map[string]any{{"id": "m", "object": "model"}}})
	}))
	t.Cleanup(srv.Close)

	cfg := realConfig()
	cfg.ModelManagement.Transport = "local"
	cfg.ModelManagement.Endpoint = srv.URL
	cfg.ModelManagement.MaxConcurrency = 4
	cfg.ModelManagement.APIKeyFile = writeKeyFile(t, "sk-engine\n")
	deps, err := BuildDependencies(cfg, DependencyOptions{
		Keeper: &daemonKeeperProfileResolverStub{
			profile:      daemonCurrentProfile("profile-only", 1, 11),
			modelProfile: chainclient.CurrentModelProfileSnapshot{Profile: daemonCurrentProfile("combined", 1, 13)},
		},
		TxClient: txclienttest.NewFake(),
	})
	if err != nil {
		t.Fatalf("BuildDependencies() error = %v", err)
	}
	local, ok := deps.Model.(*modelservice.LocalService)
	if !ok {
		t.Fatalf("Model = %T, want *modelservice.LocalService", deps.Model)
	}
	if _, err := local.ListCapabilities(context.Background(), modelservice.ListCapabilitiesRequest{}); err != nil {
		t.Fatalf("ListCapabilities() error = %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if seen != "Bearer sk-engine" {
		t.Fatalf("Authorization = %q, want Bearer sk-engine", seen)
	}
}
