package daemon

import (
	"context"
	"errors"
	"time"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/diagnostics"
)

// DependencyDiffusionService is the readiness row of the ivc worker service a
// node with a diffusion block generates through. It gates the workload of a
// diffusion-only node (config.DiffusionOnly), in the place model_service holds
// on a text node; on a mixed node it is reported and optional, so a mixed node
// gates exactly as a text node does.
const DependencyDiffusionService = "diffusion_service"

// diffusionProbeTimeout bounds one health read of the ivc worker service, as
// the other per-pass probes are bounded, so a stuck service cannot stall the
// readiness pass.
const diffusionProbeTimeout = 5 * time.Second

// workloadDependencyNames are the boundaries that must be ready before this
// node's workload runs. A text node (and a mixed one, and an audit-only one,
// whose model_service reports itself ready) waits for its model service; a
// diffusion-only node has none and waits for the ivc worker service instead.
// tx_broadcaster gates only when an enabled path submits a transaction
// (config.RequiresWorkloadTx).
func workloadDependencyNames(cfg config.Config) []string {
	names := []string{"chain", "model_service", "store", "keeper", "builder_descriptor"}
	if cfg.DiffusionOnly() {
		names = []string{"chain", DependencyDiffusionService, "store", "keeper", "builder_descriptor"}
	}
	if cfg.RequiresWorkloadTx() {
		names = append(names, "tx_broadcaster")
	}
	return names
}

// diffusionServiceStatus is the diffusion_service row: required on a
// diffusion-only node, optional on a mixed one.
func diffusionServiceStatus(cfg config.Config, ready bool, message string) diagnostics.DependencyStatus {
	status := realStatus(DependencyDiffusionService, cfg.Diffusion.ServiceURL, ready, message)
	status.Optional = !cfg.DiffusionOnly()
	return status
}

// noTextModelServiceStatus is model_service on a node that runs none by
// design. It is reported ready, as for an audit-only node: the boundary is not
// this node's to wait for, and a red row would only mislead /readyz.
func noTextModelServiceStatus() diagnostics.DependencyStatus {
	return realStatus("model_service", "", true, "")
}

// SetDiffusionProbe hands the readiness pass the ivc worker service's health
// check. cortexd builds the DiffusionWorker after the runtime, so the probe is
// attached here rather than through RuntimeOptions; until it is, a node with a
// diffusion block reports diffusion_service as not ready.
func (r *Runtime) SetDiffusionProbe(probe ReadinessProbe) {
	if r == nil {
		return
	}
	r.diffusionProbeMu.Lock()
	r.diffusionProbe = probe
	r.diffusionProbeMu.Unlock()
}

// checkDiffusionServiceReadiness reads the ivc worker service's health on
// every readiness pass, so a service that stops answering takes a
// diffusion-only node's workload down and one that comes back brings it up,
// rather than being checked once at startup. It returns a status with no name
// for a node without a diffusion block, which is then not reported at all.
func (r *Runtime) checkDiffusionServiceReadiness(ctx context.Context) diagnostics.DependencyStatus {
	if r == nil || !r.cfg.Diffusion.Enabled() {
		return diagnostics.DependencyStatus{}
	}
	r.diffusionProbeMu.RLock()
	probe := r.diffusionProbe
	r.diffusionProbeMu.RUnlock()
	if probe == nil {
		return diffusionServiceStatus(r.cfg, false, "the diffusion worker is not built yet")
	}
	probeCtx, cancel := context.WithTimeout(ctx, diffusionProbeTimeout)
	defer cancel()
	if err := probe.Probe(probeCtx); err != nil {
		return diffusionServiceStatus(r.cfg, false, "ivc worker service: "+err.Error())
	}
	status := diffusionServiceStatus(r.cfg, true, "")
	status.Configured = true
	return status
}

// Probe is the DiffusionWorker's readiness probe: in MM7 loopback mode it runs
// an authenticated GET /internal/ivc/readyz probe across all configured worker
// URLs (recording the served model set for ServesProfile, R3-12 H-8 & M-1);
// in legacy ivc.service mode it reads /v1/health.
func (d *DiffusionWorker) Probe(ctx context.Context) error {
	if d == nil {
		return errors.New("diffusion needs the ivc worker service")
	}
	if d.isMM7Loopback() {
		return d.probeMM7Readyz(ctx)
	}
	if d.cfg.Service == nil {
		return errors.New("diffusion needs the ivc worker service")
	}
	_, err := d.cfg.Service.Health(ctx)
	return err
}
