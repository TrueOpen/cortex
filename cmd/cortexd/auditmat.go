package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/evidence"
)

// newAuditMaterialPlane builds the Worker side of the V1 audit material plane
// (C4) from the audit_material block, or nil when it is off. Off, the node
// starts nothing for it: no goroutine, listener, chain read or transaction.
func newAuditMaterialPlane(cfg config.Config, rt *daemon.Runtime, diffusion *daemon.DiffusionWorker) (*daemon.AuditMaterialPlane, error) {
	a := cfg.AuditMaterial
	if !a.Enabled || rt == nil {
		return nil, nil
	}
	a = a.WithDefaults()
	keeper, ok := rt.Dependencies.Keeper.(daemon.AuditMaterialKeeper)
	if !ok {
		return nil, fmt.Errorf("audit_material needs a Keeper client that reads V1AuditMaterial, service keys and Task Builders")
	}
	if rt.BuilderEndpoints == nil {
		return nil, fmt.Errorf("audit_material needs the Builder endpoint resolver (task-data plane)")
	}
	ev, err := evidence.NewStore(cfg.Artifacts.Root, &evidence.LayoutStoreIndex{Store: rt.Store})
	if err != nil {
		return nil, fmt.Errorf("audit_material evidence store: %w", err)
	}
	plane, err := daemon.NewAuditMaterialPlane(daemon.AuditMaterialPlaneConfig{
		ChainID: cfg.ChainID, Operator: cfg.LocalIdentity.OperatorAddress,
		KeyDir: a.KeyDir, AllowNoRAMFS: a.AllowNonRAMFSForTests,
		PollEvery: time.Duration(a.PollIntervalMS) * time.Millisecond, RescueMargin: a.RescueMarginBlocks,
		ReconcileEvery: time.Duration(a.ReconcileIntervalMS) * time.Millisecond, WatchLimit: a.WatchLimit,
		LifecycleCap: a.LifecycleCapBlocks, KeyListen: a.KeyServiceListen,
		KeyEndpoint: a.KeyServiceEndpoint, TLSCertFile: a.KeyServiceTLSCertFile, TLSKeyFile: a.KeyServiceTLSKeyFile,
		Limits: auditmat.Limits{MaxBytes: a.MaxKeyDirBytes, MaxTasks: a.MaxKeyDirTasks, BrakeBPS: a.AdmissionBrakeBPS},
		Keeper: keeper, Store: rt.Store, Evidence: ev, Endpoints: rt.BuilderEndpoints,
		Transport: builderclient.TaskDataTransport{
			AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor, DowngradeEndpointTLS: cfg.Nexus.DowngradeDescriptorTLS},
		BuilderHTTP: builderclient.NewLoraStoreHTTPClient(),
		UploadHTTP:  &http.Client{Timeout: 5 * time.Minute},
		Runtime:     rt, Logger: slog.Default(), Diffusion: diffusion,
	})
	if err != nil {
		return nil, err
	}
	// A key directory near its limit stops new orders through the handraise
	// capability gate; the material already retained still fits.
	if rt.CapabilityGate != nil {
		rt.CapabilityGate.AddAdmissionBrake(plane.AdmissionBrake())
	} else {
		slog.Warn("audit_material: no handraise capability gate; a full key directory only refuses new material, it does not stop new orders")
	}
	return plane, nil
}

// auditMaterialRunners are the task pass and the AuditKeyService listener.
func auditMaterialRunners(p *daemon.AuditMaterialPlane) []runtimeRunner {
	if p == nil {
		return nil
	}
	return []runtimeRunner{p.Run, p.ServeKeys}
}
