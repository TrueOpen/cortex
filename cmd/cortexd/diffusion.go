package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/observability"
	"github.com/TrueOpen/cortex/internal/taskdataauth"
	"github.com/TrueOpen/cortex/internal/txclient"
)

// newDiffusionWorker builds the node's image and video side from the
// diffusion block, or nil when it is off. The registry is checked against the
// pinned SHA-256 here, so a node with the wrong file refuses to start rather
// than offering a profile it would refuse every order of.
func newDiffusionWorker(cfg config.Config, rt *daemon.Runtime) (*daemon.DiffusionWorker, error) {
	d := cfg.Diffusion
	if !d.Enabled() || rt == nil {
		return nil, nil
	}
	registry, err := daemon.LoadDiffusionRegistry(d.RegistryPath, d.RegistrySHA256)
	if err != nil {
		return nil, err
	}
	chain, ok := rt.Dependencies.Keeper.(daemon.DiffusionAuditChain)
	if !ok {
		return nil, fmt.Errorf("diffusion needs a Keeper client that reads anchor audits")
	}
	var submitter func() (txclient.Client, string)
	if cfg.Tx.Enabled {
		submitter = rt.WorkloadSubmitter
	}
	service := &imgvid.Service{BaseURL: d.ServiceURL, GenerateTimeout: time.Duration(d.GenerateTimeoutMS) * time.Millisecond}
	// LoRA files are fetched from the task's Task Builders' stores, then the
	// configured dispatch Builders, over the same pinned TLS as task data.
	var loraSources func(context.Context, string, string, uint32) ([]imgvid.LoraSource, error)
	if rt.BuilderEndpoints != nil {
		stores := daemon.BuilderLoraStores{Endpoints: rt.BuilderEndpoints, Selected: rt.SelectedTaskBuilders, Extra: cfg.Dispatch.Builders,
			Transport: builderclient.TaskDataTransport{
				AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor, DowngradeEndpointTLS: cfg.Nexus.DowngradeDescriptorTLS}}
		if rt.TaskDataAuth != nil {
			// The stores serve a file only on a read signed for a profile it was checked against.
			stores.Auth = rt.TaskDataAuth
		}
		loraSources = stores.Sources
	}
	// Signed reads of the data endpoint's /input/ and /lora/ are checked
	// against the requester's service key on chain.
	serviceKeys, _ := rt.Dependencies.Keeper.(taskdataauth.CurrentServiceKeyReader)
	ms := func(v uint64) time.Duration { return time.Duration(v) * time.Millisecond }
	worker, err := daemon.NewDiffusionWorker(daemon.DiffusionWorkerConfig{
		GenerateTimeouts: imgvid.GenerateTimeouts{Fixed: ms(d.GenerateTimeoutMS), Base: ms(d.GenerateTimeoutBaseMS),
			WorkFactor: d.GenerateTimeoutWorkFactor, QueueWait: ms(d.GenerateQueueWaitMS)},
		BlockInterval: ms(d.BlockIntervalMS),
		Service:       service, Registry: registry, StateDir: d.StateDir, PublicBaseURL: d.DataPublicBaseURL,
		LoraDir: d.LoraDir, LoraSources: loraSources, ChainID: cfg.ChainID, ServiceKeys: serviceKeys,
		Operator: cfg.LocalIdentity.OperatorAddress, Chain: chain, Submitter: submitter, DiffusionOnly: cfg.DiffusionOnly(),
		FeeCap:    txclient.Coin{Amount: cfg.Tx.MaxFeeAmount, Denom: cfg.Tx.FeeDenom},
		PollEvery: time.Duration(d.OpeningPollMS) * time.Millisecond,
		MediaCAS:                  rt.MediaCAS,
		CASDir:                    cfg.ADR0047.MediaCAS.SpoolDir,
		EnforceASRPaidDurationCap: d.EnforceASRPaidDurationCap,
		Logger:                    slog.Default(),
	})
	if err != nil {
		return nil, err
	}
	// From here the readiness pass reads the service's health every pass:
	// diffusion_service gates a diffusion-only node's workload, and is
	// reported on a mixed node.
	rt.SetDiffusionProbe(worker)
	// The service may still be loading its model; its absence is reported,
	// and a task that reaches it before it answers is retried.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if health, err := service.Health(ctx); err != nil {
		slog.Warn("the ivc worker service does not answer yet", "service_url", d.ServiceURL, "error", err)
	} else {
		slog.Info("ivc worker service ready", "model", health.Model, "model_id", health.ModelID, "env_class_id", health.EnvClassID)
	}
	return worker, nil
}

// registerDiffusionHealth adds the diffusion_service row before any readiness
// lands: it gates /readyz on a diffusion-only node and is optional on a mixed
// one, matching the workload gate (daemon.DependencyDiffusionService). Fake
// mode runs no readiness pass, so nothing would ever probe the row there.
func registerDiffusionHealth(health *observability.Health, cfg config.Config) {
	if health == nil || !cfg.Diffusion.Enabled() || !cfg.UsesRealDependencies() {
		return
	}
	health.RegisterDependency(daemon.DependencyDiffusionService, cfg.DiffusionOnly())
}

// diffusionRunners are the data endpoint and the opening watcher.
func diffusionRunners(cfg config.Config, worker *daemon.DiffusionWorker) []runtimeRunner {
	if worker == nil {
		return nil
	}
	listen := cfg.Diffusion.DataListen
	return []runtimeRunner{
		func(ctx context.Context) error { return worker.ServeData(ctx, listen) },
		worker.Run,
	}
}
