package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/imgvid"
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
	worker, err := daemon.NewDiffusionWorker(daemon.DiffusionWorkerConfig{
		Service: service, Registry: registry, StateDir: d.StateDir, PublicBaseURL: d.DataPublicBaseURL,
		Operator: cfg.LocalIdentity.OperatorAddress, Chain: chain, Submitter: submitter,
		FeeCap:    txclient.Coin{Amount: cfg.Tx.MaxFeeAmount, Denom: cfg.Tx.FeeDenom},
		PollEvery: time.Duration(d.OpeningPollMS) * time.Millisecond, Logger: slog.Default(),
	})
	if err != nil {
		return nil, err
	}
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
