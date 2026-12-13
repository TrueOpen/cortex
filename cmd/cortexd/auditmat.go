package main

import (
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/evidence"
)

// newAuditMaterialPlane builds the Worker side of the V1 audit material plane
// (C4) from the audit_material block, or nil when it is off. Off, the node
// starts nothing for it: no goroutine, listener, chain read or transaction.
func newAuditMaterialPlane(cfg config.Config, rt *daemon.Runtime) (*daemon.AuditMaterialPlane, error) {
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
	return daemon.NewAuditMaterialPlane(daemon.AuditMaterialPlaneConfig{
		ChainID: cfg.ChainID, Operator: cfg.LocalIdentity.OperatorAddress,
		KeyDir: a.KeyDir, AllowNoRAMFS: a.AllowNonRAMFSForTests,
		PollEvery: time.Duration(a.PollIntervalMS) * time.Millisecond, RescueMargin: a.RescueMarginBlocks,
		LifecycleCap: a.LifecycleCapBlocks, KeyListen: a.KeyServiceListen,
		Keeper: keeper, Store: rt.Store, Evidence: ev, Endpoints: rt.BuilderEndpoints,
		Transport: builderclient.TaskDataTransport{
			AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor, DowngradeEndpointTLS: cfg.Nexus.DowngradeDescriptorTLS},
		BuilderHTTP: builderclient.NewLoraStoreHTTPClient(),
		UploadHTTP:  &http.Client{Timeout: 5 * time.Minute},
		Runtime:     rt, Logger: slog.Default(),
	})
}

// auditMaterialRunners are the task pass and the AuditKeyService listener.
func auditMaterialRunners(p *daemon.AuditMaterialPlane) []runtimeRunner {
	if p == nil {
		return nil
	}
	return []runtimeRunner{p.Run, p.ServeKeys}
}
