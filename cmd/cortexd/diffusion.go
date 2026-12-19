package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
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
	var (
		service     *imgvid.Service
		mm7Loopback *imgvid.MM7LoopbackClient
	)
	if d.MM7Loopback {
		secret, sErr := readLoopbackSecret(d.MM7LoopbackSecretFile, "TRUEOPEN_IVC_LOOPBACK_SECRET")
		if sErr != nil {
			return nil, fmt.Errorf("diffusion.mm7_loopback_secret_file: %w", sErr)
		}
		bearer, bErr := readLoopbackSecret(d.MM7BearerTokenFile, "TRUEOPEN_MM7_BEARER_TOKEN", "WORKER_API_BEARER_TOKEN")
		if bErr != nil {
			return nil, fmt.Errorf("diffusion.mm7_bearer_token_file: %w", bErr)
		}
		loraCatalog, cErr := imgvid.LoadMM7LoraCatalog(d.MM7LoraCatalogPath)
		if cErr != nil {
			return nil, cErr
		}
		modelURLs, mErr := d.MM7ModelServiceURLs.Entries()
		if mErr != nil {
			return nil, fmt.Errorf("diffusion.mm7_model_service_urls: %w", mErr)
		}
		var mtlsCfg *imgvid.MM7MTLSConfig
		if candidate := (&imgvid.MM7MTLSConfig{
			CAFile:         d.MM7MTLSCAFile,
			PubkeyHash:     d.MM7MTLSPubkeyHash,
			ClientCertFile: d.MM7MTLSClientCertFile,
			ClientKeyFile:  d.MM7MTLSClientKeyFile,
			ServerName:     d.MM7MTLSServerName,
		}); candidate.Enabled() {
			mtlsCfg = candidate
		}
		mm7Loopback = &imgvid.MM7LoopbackClient{
			BaseURL:                        d.ServiceURL,
			ModelBaseURLs:                  modelURLs,
			Secret:                         secret,
			BearerToken:                    bearer,
			AllowedCIDRs:                   d.MM7AllowedCIDRs,
			MTLS:                           mtlsCfg,
			LoraCatalog:                    loraCatalog,
			GenerateTimeout:                time.Duration(d.GenerateTimeoutMS) * time.Millisecond,
			MaxOpeningBytes:                d.MM7MaxOpeningBytes,
			MaxStageBundleBytes:            d.MM7MaxStageBundleBytes,
			AllowInsecurePlainHTTPForTests: d.MM7AllowInsecurePlainHTTPForTests,
		}
		if _, _, _, vErr := mm7Loopback.ValidateConfig(); vErr != nil {
			return nil, fmt.Errorf("diffusion mm7_loopback: %w", vErr)
		}
	} else {
		service = &imgvid.Service{BaseURL: d.ServiceURL, GenerateTimeout: time.Duration(d.GenerateTimeoutMS) * time.Millisecond}
	}
	// LoRA files are fetched from the task's Task Builders' stores, then the
	// configured dispatch Builders, over the same pinned TLS as task data.
	// In MM7 loopback mode, Builder LoRA fetches are skipped and only the local
	// whitelisted lora_catalog.yaml is used (R3-13 M-8).
	var loraSources func(context.Context, string, string, uint32) ([]imgvid.LoraSource, error)
	if !d.MM7Loopback && rt.BuilderEndpoints != nil {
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
		Service:       service, MM7Loopback: mm7Loopback, Registry: registry, StateDir: d.StateDir, PublicBaseURL: d.DataPublicBaseURL,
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
	rt.BindEngineGenerations(worker.EngineGenerations())
	// The service may still be loading its model; its absence is reported,
	// and a task that reaches it before it answers is retried.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if mm7Loopback != nil {
		if err := worker.Probe(ctx); err != nil {
			slog.Warn("the local mm7 worker failed authenticated readiness probe", "service_url", d.ServiceURL, "error", err)
		} else {
			slog.Info("local mm7 worker passed authenticated readiness probe", "service_url", d.ServiceURL)
		}
	} else if health, err := service.Health(ctx); err != nil {
		slog.Warn("the ivc worker service does not answer yet", "service_url", d.ServiceURL, "error", err)
	} else {
		slog.Info("ivc worker service ready", "model", health.Model, "model_id", health.ModelID, "env_class_id", health.EnvClassID)
	}
	return worker, nil
}

// readLoopbackSecret reads a secret from an owner-only (0600 or stricter) regular
// file (inspecting the open file descriptor to eliminate check-then-read TOCTOU, L-5)
// when path is set, otherwise from the first non-empty fallback environment variable.
func readLoopbackSecret(path string, envNames ...string) (string, error) {
	cleanPath := strings.TrimSpace(path)
	if cleanPath != "" {
		linfo, err := os.Lstat(cleanPath)
		if err != nil {
			return "", err
		}
		if !linfo.Mode().IsRegular() {
			return "", fmt.Errorf("%q must be a regular file", cleanPath)
		}
		f, err := os.Open(cleanPath)
		if err != nil {
			return "", err
		}
		defer f.Close()
		finfo, err := f.Stat()
		if err != nil {
			return "", err
		}
		if !finfo.Mode().IsRegular() || !os.SameFile(linfo, finfo) {
			return "", fmt.Errorf("%q must be a regular file without symlink swap", cleanPath)
		}
		if finfo.Mode().Perm()&0o077 != 0 {
			return "", fmt.Errorf("%q must not be readable by group or others (0600 or stricter)", cleanPath)
		}
		raw, err := io.ReadAll(io.LimitReader(f, 4096))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(raw)), nil
	}
	for _, env := range envNames {
		if v := strings.TrimSpace(os.Getenv(env)); v != "" {
			return v, nil
		}
	}
	return "", nil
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
	listen := strings.TrimSpace(cfg.Diffusion.DataListen)
	if cfg.Diffusion.MM7Loopback && listen == "" {
		return []runtimeRunner{worker.Run}
	}
	return []runtimeRunner{
		func(ctx context.Context) error { return worker.ServeData(ctx, listen) },
		worker.Run,
	}
}
