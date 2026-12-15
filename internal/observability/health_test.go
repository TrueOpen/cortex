package observability

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/diagnostics"
)

func TestHealthzIsLive(t *testing.T) {
	health := NewHealth()
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	rec := httptest.NewRecorder()

	health.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestReadyzIsFalseWhenDependenciesAreUnhealthy(t *testing.T) {
	health := NewHealth()
	health.SetDependency("chain", false)
	health.SetDependency("model", true)
	health.SetDependency("store", true)
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()

	health.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestSetDependencyRejectsUnknownDependency(t *testing.T) {
	health := NewHealth()

	err := health.SetDependency("builder", true)

	if err == nil {
		t.Fatalf("SetDependency() error = nil, want error")
	}
	if !errors.Is(err, ErrUnknownDependency) {
		t.Fatalf("SetDependency() error = %v, want ErrUnknownDependency", err)
	}
}

func TestReadyzIsTrueWhenAllDependenciesAreHealthy(t *testing.T) {
	health := NewHealth()
	if err := health.SetDependency("chain", true); err != nil {
		t.Fatalf("SetDependency(chain): %v", err)
	}
	if err := health.SetDependency("model", true); err != nil {
		t.Fatalf("SetDependency(model): %v", err)
	}
	if err := health.SetDependency("store", true); err != nil {
		t.Fatalf("SetDependency(store): %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()

	health.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestReadyzDisplaysSecurityWarning(t *testing.T) {
	health := NewHealth()
	for _, name := range []string{"chain", "model", "store"} {
		if err := health.SetDependency(name, true); err != nil {
			t.Fatalf("SetDependency(%s): %v", name, err)
		}
	}
	health.SetWarning("UNSAFE_TRUSTED_TRANSPORT")
	health.SetWarning("UNSAFE_TRUSTED_TRANSPORT")
	rec := httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "ready UNSAFE_TRUSTED_TRANSPORT") {
		t.Fatalf("/readyz = %d %q", rec.Code, rec.Body.String())
	}
}

func TestIntegrationHealthRequiresKeeperIdentityNexusAndTxBroadcaster(t *testing.T) {
	health := NewIntegrationHealthWithRuntimeRequirements(true, true, true)
	for _, name := range []string{"chain", "model_service", "store", "keeper", "keeper_identity"} {
		if err := health.SetDependency(name, true); err != nil {
			t.Fatalf("SetDependency(%s): %v", name, err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()

	health.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d until tx broadcaster is ready", rec.Code, http.StatusServiceUnavailable)
	}
	if err := health.SetDependency("tx_broadcaster", true); err != nil {
		t.Fatalf("SetDependency(tx_broadcaster): %v", err)
	}
	if err := health.SetDependency(DependencyChainSync, true); err != nil {
		t.Fatalf("SetDependency(chain_sync): %v", err)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d until model support is ready", rec.Code, http.StatusServiceUnavailable)
	}
	if err := health.SetDependency("model_support", true); err != nil {
		t.Fatalf("SetDependency(model_support): %v", err)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d until the Builder descriptor is verified", rec.Code, http.StatusServiceUnavailable)
	}
	if err := health.SetDependency("builder_descriptor", true); err != nil {
		t.Fatalf("SetDependency(builder_descriptor): %v", err)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d until the workload is running", rec.Code, http.StatusServiceUnavailable)
	}
	if err := health.SetDependency(DependencyWorkload, true); err != nil {
		t.Fatalf("SetDependency(workload): %v", err)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz status = %d, want %d", rec.Code, http.StatusOK)
	}
}

// Every other dependency describes a boundary the node talks to. A node whose
// workload has stopped still reaches all of them, so without this /readyz
// answers 200 for a node that cannot take any work.
func TestIntegrationHealthReportsNotReadyWhenWorkloadStops(t *testing.T) {
	health := NewIntegrationHealthWithRuntimeRequirements(true, true, true)
	for _, name := range []string{"chain", "model_service", "store", "keeper", "keeper_identity", "model_support", "builder_descriptor", "tx_broadcaster", DependencyChainSync, DependencyWorkload} {
		if err := health.SetDependency(name, true); err != nil {
			t.Fatalf("SetDependency(%s): %v", name, err)
		}
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz status = %d, want %d while serving", rec.Code, http.StatusOK)
	}

	// The workload exits; every boundary it depended on is still reachable.
	if err := health.SetDependency(DependencyWorkload, false); err != nil {
		t.Fatalf("SetDependency(workload): %v", err)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d once the workload has stopped", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestIntegrationHealthAllowsOptionalTxBroadcasterToBeUnready(t *testing.T) {
	health := NewIntegrationHealthWithTxRequirement(false)
	for _, name := range []string{"chain", "model_service", "store", "keeper", "keeper_identity", "model_support", "builder_descriptor", DependencyChainSync, DependencyWorkload} {
		if err := health.SetDependency(name, true); err != nil {
			t.Fatalf("SetDependency(%s): %v", name, err)
		}
	}
	if err := health.SetDependency("tx_broadcaster", false); err != nil {
		t.Fatalf("SetDependency(tx_broadcaster): %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/readyz status = %d, want %d with optional tx broadcaster", rec.Code, http.StatusOK)
	}
}

func TestHealthApplyDependencyStatuses(t *testing.T) {
	health := NewIntegrationHealthWithRuntimeRequirements(true, true, true)
	err := health.Apply([]diagnostics.DependencyStatus{
		{Name: "chain", Ready: true},
		{Name: "model_service", Ready: true},
		{Name: "store", Ready: true},
		{Name: "keeper", Ready: true},
		{Name: "builder_descriptor", Ready: false, Error: "Builder service descriptor has not been verified yet"},
		{Name: "tx_broadcaster", Ready: true},
	})
	if err != nil {
		t.Fatalf("Apply() error = %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()

	health.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
}

func TestHealthApplyRejectsUnknownDependencyStatus(t *testing.T) {
	health := NewIntegrationHealthWithRuntimeRequirements(true, true, true)

	err := health.Apply([]diagnostics.DependencyStatus{{Name: "builder", Ready: true}})

	if err == nil {
		t.Fatalf("Apply() error = nil, want error")
	}
	if !errors.Is(err, ErrUnknownDependency) {
		t.Fatalf("Apply() error = %v, want ErrUnknownDependency", err)
	}
}

func TestHealthApplyRejectsUnknownDependencyWithoutPartialUpdate(t *testing.T) {
	health := NewIntegrationHealthWithRuntimeRequirements(true, true, true)

	err := health.Apply([]diagnostics.DependencyStatus{
		{Name: "chain", Ready: true},
		{Name: "builder", Ready: true},
	})

	if err == nil {
		t.Fatalf("Apply() error = nil, want error")
	}
	if !errors.Is(err, ErrUnknownDependency) {
		t.Fatalf("Apply() error = %v, want ErrUnknownDependency", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if err := health.SetDependency("model_service", true); err != nil {
		t.Fatalf("SetDependency(model_service): %v", err)
	}
	if err := health.SetDependency("store", true); err != nil {
		t.Fatalf("SetDependency(store): %v", err)
	}
	if err := health.SetDependency("keeper", true); err != nil {
		t.Fatalf("SetDependency(keeper): %v", err)
	}
	if err := health.SetDependency("builder_descriptor", true); err != nil {
		t.Fatalf("SetDependency(builder_descriptor): %v", err)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d; Apply partially updated chain", rec.Code, http.StatusServiceUnavailable)
	}
}

// "not ready" alone gives an operator nothing to act on, and the
// readiness-only dependencies (workload, chain_sync) do not appear in
// cortexctl diagnostics, which reports the boundaries resolved at startup.
func TestReadyzNamesTheBlockingDependencies(t *testing.T) {
	health := NewIntegrationHealthWithRuntimeRequirements(true, true, true)
	for _, name := range []string{"chain", "model_service", "store", "keeper", "keeper_identity", "model_support", "tx_broadcaster"} {
		if err := health.SetDependency(name, true); err != nil {
			t.Fatalf("SetDependency(%s): %v", name, err)
		}
	}
	// Only the workload is missing.
	rec := httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want %d", rec.Code, http.StatusServiceUnavailable)
	}
	if !strings.Contains(rec.Body.String(), DependencyWorkload) {
		t.Fatalf("/readyz body = %q, want it to name %q", rec.Body.String(), DependencyWorkload)
	}
	if strings.Contains(rec.Body.String(), "keeper_identity") {
		t.Fatalf("/readyz body = %q, want only the unready dependencies", rec.Body.String())
	}
}

func TestMetricsRouteServesAttachedMetricsWithReadiness(t *testing.T) {
	health := NewHealth()
	_ = health.SetDependency("chain", true)
	health.AttachMetrics(NewMetricsHandler(func(context.Context) (NodeState, error) {
		ready, deps := health.Readiness()
		return NodeState{Ready: ready, Dependencies: deps}, nil
	}))

	rec := httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics code = %d, want 200", rec.Code)
	}
	for _, want := range []string{"cortex_ready 0", `cortex_dependency_ready{dependency="chain"} 1`, `cortex_dependency_ready{dependency="store"} 0`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Fatalf("/metrics missing %q; body:\n%s", want, rec.Body.String())
		}
	}
}

// The route must stay a valid scrape target before metrics are attached.
func TestMetricsRouteIsEmptyWithoutMetrics(t *testing.T) {
	rec := httptest.NewRecorder()
	NewHealth().Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("/metrics code = %d, want 200", rec.Code)
	}
	if body := rec.Body.String(); body != "" {
		t.Fatalf("/metrics body = %q, want empty", body)
	}
}

func TestHealthRegisterDependency(t *testing.T) {
	h := NewIntegrationHealthWithRuntimeRequirements(false, false, false)
	if err := h.SetDependency("dispatch_stream:b1", true); err != ErrUnknownDependency {
		t.Fatalf("unregistered = %v", err)
	}
	h.RegisterDependency("dispatch_stream:b1", false)
	h.RegisterDependency("dispatch_streams", true)
	h.RegisterDependency("dispatch_streams", true)
	for _, name := range []string{"chain", "model_service", "store", "keeper", "keeper_identity", "model_support", "builder_descriptor"} {
		_ = h.SetDependency(name, true)
	}
	if ready, _ := h.Readiness(); ready {
		t.Fatal("the required aggregate stream row is not ready yet")
	}
	_ = h.SetDependency("dispatch_streams", true)
	if ready, deps := h.Readiness(); !ready || deps["dispatch_stream:b1"] {
		t.Fatalf("ready = %v deps = %v: an optional row never blocks", ready, deps)
	}
}

// A non-gating row's detail is printed by /readyz without changing its
// answer: a profile serving without its tokenizer vocabulary is degraded, not
// unready, and must still be seen.
func TestReadyzPrintsDegradedDetailsWithoutGating(t *testing.T) {
	health := NewHealth()
	for _, name := range []string{"chain", "model", "store"} {
		if err := health.SetDependency(name, true); err != nil {
			t.Fatalf("SetDependency(%s): %v", name, err)
		}
	}
	const row = "profile_tokenizer:abc@1"
	if err := health.SetDetail(row, "missing"); err != ErrUnknownDependency {
		t.Fatalf("SetDetail on an unregistered row = %v, want ErrUnknownDependency", err)
	}
	health.RegisterDependency(row, false)
	if err := health.SetDetail(row, "missing: no snapshot of Org/Model@017b"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK || rec.Body.String() != "ready\ndegraded profile_tokenizer:abc@1: missing: no snapshot of Org/Model@017b\n" {
		t.Fatalf("/readyz = %d %q", rec.Code, rec.Body.String())
	}
	if ready, deps := health.Readiness(); !ready || deps[row] {
		t.Fatalf("Readiness() = %v, %v; want ready with the row reported not ready", ready, deps)
	}
	if err := health.SetDetail(row, ""); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	health.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Body.String() != "ready\n" {
		t.Fatalf("/readyz after the detail cleared = %q", rec.Body.String())
	}
}
