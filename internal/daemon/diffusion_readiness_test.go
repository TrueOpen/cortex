package daemon

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/modelservice"
)

func withDiffusion(cfg config.Config) config.Config {
	cfg.Diffusion = config.DiffusionConfig{
		ServiceURL: "http://127.0.0.1:8090", RegistryPath: "/etc/cortex/ivc/registry.json",
		RegistrySHA256: strings.Repeat("a", 64), StateDir: "/var/lib/cortex/diffusion",
		DataListen: "127.0.0.1:8095", DataPublicBaseURL: "https://worker.example/ivc",
	}
	return cfg
}

func diffusionOnlyConfig() config.Config {
	cfg := withDiffusion(realConfig())
	cfg.ModelManagement.Transport, cfg.ModelManagement.Endpoint = "", ""
	return cfg
}

// switchableProbe is the ivc worker service's health, turned up and down by
// the test.
type switchableProbe struct{ down atomic.Bool }

func (p *switchableProbe) Probe(context.Context) error {
	if p.down.Load() {
		return errors.New("connection refused")
	}
	return nil
}

// unhealthyModel is a model service that answers its health probe unhealthy.
type unhealthyModel struct{ modelservice.Client }

func (unhealthyModel) Health(context.Context, modelservice.HealthRequest) (modelservice.HealthResponse, error) {
	return modelservice.HealthResponse{Healthy: false}, nil
}

// profileKeeperReader serves every configured profile under one runtime class.
type profileKeeperReader struct {
	confirmationKeeperReader
	runtimeClass string
}

func (r profileKeeperReader) CurrentModelProfile(ctx context.Context, modelID, version string) (chainclient.CurrentModelProfileSnapshot, error) {
	snapshot, err := r.confirmationKeeperReader.CurrentModelProfile(ctx, modelID, version)
	snapshot.Profile.RuntimeClass = r.runtimeClass
	return snapshot, err
}

func buildReadinessRuntime(t *testing.T, cfg config.Config, model modelservice.Client, keeper KeeperClient, probe ReadinessProbe) *Runtime {
	t.Helper()
	cfg.Store.Path = filepath.Join(t.TempDir(), "cortex.kv")
	rt, err := BuildRuntimeWithOptions(context.Background(), cfg, RuntimeOptions{
		ModelClient:                 model,
		Keeper:                      keeper,
		SigningClient:               incapableSigner{capable: true},
		TrustInjectedSignerForTests: true,
		ChainStatus:                 staticChainStatusReader{height: 200, chainID: cfg.ChainID},
		DiffusionProbe:              probe,
	})
	if err != nil {
		t.Fatalf("BuildRuntimeWithOptions() error = %v", err)
	}
	t.Cleanup(func() { _ = rt.Close() })
	return rt
}

func diffusionStatusOf(readiness WorkloadReadiness) (string, bool, bool) {
	for _, status := range readiness.DependencyStatuses() {
		if status.Name == DependencyDiffusionService {
			return status.Error, status.Ready, true
		}
	}
	return "", false, false
}

// The gate is role-aware: only a diffusion-only node swaps model_service for
// diffusion_service. A text node and a mixed node gate on the list they always
// did.
func TestWorkloadDependencyNamesByRole(t *testing.T) {
	textNames := []string{"chain", "model_service", "store", "keeper", "builder_descriptor"}
	if got := workloadDependencyNames(realConfig()); !reflect.DeepEqual(got, textNames) {
		t.Fatalf("text node gates on %v, want %v", got, textNames)
	}
	if got := workloadDependencyNames(withDiffusion(realConfig())); !reflect.DeepEqual(got, textNames) {
		t.Fatalf("mixed node gates on %v, want %v", got, textNames)
	}
	want := []string{"chain", DependencyDiffusionService, "store", "keeper", "builder_descriptor"}
	if got := workloadDependencyNames(diffusionOnlyConfig()); !reflect.DeepEqual(got, want) {
		t.Fatalf("diffusion-only node gates on %v, want %v", got, want)
	}
	direct := diffusionOnlyConfig()
	direct.SelfRescue.Enabled = true
	if got := workloadDependencyNames(direct); got[len(got)-1] != "tx_broadcaster" {
		t.Fatalf("a scheduled direct path does not gate on tx_broadcaster: %v", got)
	}
}

// A text node is unchanged: its model service gates it, and it reports no
// diffusion row at all.
func TestTextNodeReadinessUnchanged(t *testing.T) {
	keeper := confirmationKeeperReader{staticKeeperIdentityReader: readyKeeperIdentityReader()}
	rt := buildReadinessRuntime(t, realConfig(), modelservice.NewFakeService(), keeper, nil)
	readiness := rt.CheckWorkloadReadiness(context.Background())
	if !readiness.Ready() {
		t.Fatalf("readiness = %#v, want ready", readiness)
	}
	if _, _, reported := diffusionStatusOf(readiness); reported {
		t.Fatal("a text node reports diffusion_service")
	}

	down := buildReadinessRuntime(t, realConfig(), unhealthyModel{modelservice.NewFakeService()}, keeper, nil)
	readiness = down.CheckWorkloadReadiness(context.Background())
	if readiness.Ready() || readiness.ModelService.Ready {
		t.Fatalf("readiness = %#v, want the unhealthy model service to hold the workload down", readiness)
	}

	// A text node still needs the verification capability.
	noVerify := readyKeeperIdentityReader()
	noVerify.capability.VerificationCapability = false
	rt = buildReadinessRuntime(t, realConfig(), modelservice.NewFakeService(), confirmationKeeperReader{staticKeeperIdentityReader: noVerify}, nil)
	readiness = rt.CheckWorkloadReadiness(context.Background())
	if readiness.Ready() || !strings.Contains(readiness.ModelSupport.Error, "VERIFIER verification") {
		t.Fatalf("model_support = %#v, want the missing verification capability named", readiness.ModelSupport)
	}
}

// A mixed node gates exactly as a text node: its model service holds the
// workload, and the ivc worker service is reported but optional.
func TestMixedNodeReadinessUnchanged(t *testing.T) {
	cfg := withDiffusion(realConfig())
	keeper := confirmationKeeperReader{staticKeeperIdentityReader: readyKeeperIdentityReader()}
	probe := &switchableProbe{}
	probe.down.Store(true)
	rt := buildReadinessRuntime(t, cfg, modelservice.NewFakeService(), keeper, probe)
	readiness := rt.CheckWorkloadReadiness(context.Background())
	if !readiness.Ready() {
		t.Fatalf("readiness = %#v, want ready: diffusion_service does not gate a mixed node", readiness)
	}
	reason, ready, reported := diffusionStatusOf(readiness)
	if !reported || ready || !strings.Contains(reason, "connection refused") || !readiness.DiffusionService.Optional {
		t.Fatalf("diffusion_service = %#v, want reported, optional, and down", readiness.DiffusionService)
	}

	probe.down.Store(false)
	down := buildReadinessRuntime(t, cfg, unhealthyModel{modelservice.NewFakeService()}, keeper, probe)
	readiness = down.CheckWorkloadReadiness(context.Background())
	if readiness.Ready() || readiness.ModelService.Ready {
		t.Fatalf("readiness = %#v, want the unhealthy model service to hold a mixed node down", readiness)
	}
}

// A diffusion-only node becomes ready with no model service at all, and with
// inference capability alone declared for its diffusion profile.
func TestDiffusionOnlyNodeReadyWithoutModelService(t *testing.T) {
	cfg := diffusionOnlyConfig()
	reader := readyKeeperIdentityReader()
	reader.capability.VerificationCapability = false
	keeper := profileKeeperReader{confirmationKeeperReader{staticKeeperIdentityReader: reader}, chainclient.RuntimeClassDiffusionStepSample}
	rt := buildReadinessRuntime(t, cfg, nil, keeper, &switchableProbe{})
	if rt.Dependencies.Model != nil {
		t.Fatalf("a diffusion-only node built a model service client: %#v", rt.Dependencies.Model)
	}
	readiness := rt.CheckWorkloadReadiness(context.Background())
	if !readiness.Ready() {
		t.Fatalf("readiness = %#v, want ready without a model service", readiness)
	}
	if !readiness.ModelService.Ready {
		t.Fatalf("model_service = %#v, want it reported ready: it is not this node's dependency", readiness.ModelService)
	}
	if _, ready, reported := diffusionStatusOf(readiness); !reported || !ready || readiness.DiffusionService.Optional {
		t.Fatalf("diffusion_service = %#v, want reported, required and ready", readiness.DiffusionService)
	}
	if err := rt.ActivateWorkload(readiness.ServiceAddress, readiness.ServicePubkey); err != nil {
		t.Fatalf("ActivateWorkload() error = %v", err)
	}
}

// A diffusion-only node whose ivc worker service is down is not ready, and the
// service is read again on every pass: when it comes back, so does the node.
func TestDiffusionOnlyNodeNotReadyWhenIVCServiceDown(t *testing.T) {
	cfg := diffusionOnlyConfig()
	reader := readyKeeperIdentityReader()
	reader.capability.VerificationCapability = false
	keeper := profileKeeperReader{confirmationKeeperReader{staticKeeperIdentityReader: reader}, chainclient.RuntimeClassDiffusionStepSample}
	probe := &switchableProbe{}
	probe.down.Store(true)
	rt := buildReadinessRuntime(t, cfg, nil, keeper, probe)
	readiness := rt.CheckWorkloadReadiness(context.Background())
	if readiness.Ready() || readiness.DependenciesReady {
		t.Fatalf("readiness = %#v, want the ivc worker service to hold the workload down", readiness)
	}
	if reason, ready, _ := diffusionStatusOf(readiness); ready || !strings.Contains(reason, "ivc worker service: connection refused") {
		t.Fatalf("diffusion_service = %#v, want the service's own reason", readiness.DiffusionService)
	}

	probe.down.Store(false)
	if readiness = rt.CheckWorkloadReadiness(context.Background()); !readiness.Ready() {
		t.Fatalf("readiness = %#v, want ready once the service answers again", readiness)
	}
	probe.down.Store(true)
	if readiness = rt.CheckWorkloadReadiness(context.Background()); readiness.Ready() {
		t.Fatal("readiness stayed up after the ivc worker service went down")
	}

	// No probe attached yet (cortexd attaches it once the DiffusionWorker is
	// built): not ready, and saying why.
	unattached := buildReadinessRuntime(t, cfg, nil, keeper, nil)
	readiness = unattached.CheckWorkloadReadiness(context.Background())
	if readiness.Ready() || !strings.Contains(readiness.DiffusionService.Error, "not built yet") {
		t.Fatalf("diffusion_service = %#v, want not ready before the probe is attached", readiness.DiffusionService)
	}
	unattached.SetDiffusionProbe(&switchableProbe{})
	if readiness = unattached.CheckWorkloadReadiness(context.Background()); !readiness.Ready() {
		t.Fatalf("readiness = %#v, want ready once the probe is attached", readiness)
	}
}

// A diffusion-only node cannot serve a text profile, so listing one keeps
// model_support red with the reason.
func TestDiffusionOnlyNodeRefusesTextProfileAtReadiness(t *testing.T) {
	reader := readyKeeperIdentityReader()
	keeper := profileKeeperReader{confirmationKeeperReader{staticKeeperIdentityReader: reader}, chainclient.RuntimeClassCausalLMPrefillLogprobs}
	rt := buildReadinessRuntime(t, diffusionOnlyConfig(), nil, keeper, &switchableProbe{})
	readiness := rt.CheckWorkloadReadiness(context.Background())
	if readiness.Ready() || !strings.Contains(readiness.ModelSupport.Error, "is not a diffusion profile") {
		t.Fatalf("model_support = %#v, want the text profile named", readiness.ModelSupport)
	}
}

// Offers: a diffusion-only Worker leaves text profiles out; a mixed one keeps
// them.
func TestDiffusionOnlyWorkerRefusesTextProfiles(t *testing.T) {
	text := chainclient.CurrentModelProfileSnapshot{Profile: chainclient.CurrentProfileSnapshot{RuntimeClass: chainclient.RuntimeClassCausalLMPrefillLogprobs}}
	if err := diffusionCapabilityProblem(&DiffusionWorker{cfg: DiffusionWorkerConfig{DiffusionOnly: true}}, text); err == nil || !strings.Contains(err.Error(), "diffusion-only") {
		t.Fatalf("diffusion-only: error %v, want the text profile refused", err)
	}
	if err := diffusionCapabilityProblem(&DiffusionWorker{}, text); err != nil {
		t.Fatalf("mixed: error %v, want the text profile kept", err)
	}
	if err := diffusionCapabilityProblem(nil, text); err != nil {
		t.Fatalf("text node: error %v, want the text profile kept", err)
	}
}

// With no model service the task runner still builds the Worker's executor
// when the node has a diffusion side, and builds no logprob verifier.
func TestTaskRunnerWorksDiffusionWithoutModelService(t *testing.T) {
	runner := NewTaskRunner(TaskRunnerConfig{Diffusion: &DiffusionWorker{}, LocalWorkerAddress: "trueopen1operator", LocalVerifierAddress: "trueopen1operator", MaxConcurrency: 1})
	if runner.cfg.InferExecutor == nil {
		t.Fatal("no infer executor for a diffusion-only node")
	}
	if runner.cfg.VerifyExecutor != nil {
		t.Fatal("a logprob verify executor without a model service")
	}
	if none := NewTaskRunner(TaskRunnerConfig{LocalWorkerAddress: "trueopen1operator", MaxConcurrency: 1}); none.cfg.InferExecutor != nil {
		t.Fatal("an infer executor with neither a model service nor a diffusion side")
	}
}

// DiffusionWorker.Probe is the ivc worker service's own health answer.
func TestDiffusionWorkerProbeReadsServiceHealth(t *testing.T) {
	var ok atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/health" {
			http.NotFound(w, r)
			return
		}
		if ok.Load() {
			_, _ = w.Write([]byte(`{"ok":true,"role":"worker","model":"sdxl"}`))
			return
		}
		_, _ = w.Write([]byte(`{"ok":false,"role":"worker"}`))
	}))
	defer server.Close()
	worker := &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{BaseURL: server.URL}}}
	if err := worker.Probe(context.Background()); err == nil {
		t.Fatal("a service reporting not ok passed the probe")
	}
	ok.Store(true)
	if err := worker.Probe(context.Background()); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	server.Close()
	if err := worker.Probe(context.Background()); err == nil {
		t.Fatal("an unreachable service passed the probe")
	}
}
