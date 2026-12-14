package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/v1verify"
)

// v1VerifyPath is the V1 Verifier path of this node (off-chain wiring
// package C), or nil when v1_verify is off. Off, nothing is built: no
// goroutine, no record store, no chain read.
type v1VerifyPath struct {
	engine    *v1verify.Engine
	keeper    daemon.V1VerifyKeeper
	operator  string
	reference bool
	log       *slog.Logger
}

// newV1Verify builds the path from the v1_verify block. The event handler is
// registered at once, before the Keeper poller runs, so no panel event is
// read past without it; the engine itself starts only once the chain locks
// this operator to the Verifier role (or it is a configured reference
// Verifier), see run.
func newV1Verify(cfg config.Config, rt *daemon.Runtime) (*v1VerifyPath, error) {
	v := cfg.V1Verify
	if !v.Enabled || rt == nil {
		return nil, nil
	}
	v = v.WithDefaults()
	keeper, ok := rt.Dependencies.Keeper.(daemon.V1VerifyKeeper)
	if !ok {
		return nil, fmt.Errorf("v1_verify needs a Keeper client that reads the V1 audit material, task facts and service keys")
	}
	operator := cfg.LocalIdentity.OperatorAddress
	chain := daemon.V1VerifyChain{Keeper: keeper}
	fetcher, err := daemon.NewV1VerifyFetcher(rt, keeper, cfg.ChainID, operator, builderclient.TaskDataTransport{
		AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor, DowngradeEndpointTLS: cfg.Nexus.DowngradeDescriptorTLS}, v.MaxBundleBytes)
	if err != nil {
		return nil, err
	}
	tx := daemon.V1VerifyTx{Runtime: rt}
	if v.Reference {
		// The only operator key cortexd loads: on a reference node only, from
		// its own files (0600), never logged (LEAD_DECISIONS 第 7 条).
		refSigner, keyRef, err := daemon.LoadReferenceOperatorKey(v.ReferenceOperatorKeyFile, v.ReferenceOperatorPasswordFile, operator)
		if err != nil {
			return nil, fmt.Errorf("v1_verify reference operator key: %w", err)
		}
		refTx, err := rt.OperatorTxClient(refSigner, keyRef, operator)
		if err != nil {
			return nil, fmt.Errorf("v1_verify reference verdicts: %w", err)
		}
		tx.Reference, tx.ReferenceAddress = refTx, operator
	}
	router := v1verify.Router{Text: v1verify.TextComputer{Model: rt.Dependencies.Model, Profiles: chain,
		ModelServiceID: cfg.LocalIdentity.ModelServiceID}}
	if step, err := newV1StepComputer(cfg, chain, keeper); err != nil {
		return nil, err
	} else if step != nil {
		router.Step = *step
	}
	records := v1verify.NewRecords(rt.Store, func(err error) bool { return errors.Is(err, store.ErrNotFound) })
	engine, err := v1verify.New(v1verify.Config{ChainID: cfg.ChainID, Operator: operator, Reference: v.Reference,
		MaxConcurrent: v.MaxConcurrent, FetchRetry: v.FetchRetry, ReportAfterBlocks: v.ReportAfterBlocks,
		ReportMarginBlocks: v.ReportMarginBlocks, RevealWarnBlocks: v.RevealWarnBlocks, MaxBundleBytes: v.MaxBundleBytes,
		PollEvery: time.Duration(v.PollIntervalMS) * time.Millisecond, ReconcileEvery: time.Duration(v.ReconcileIntervalMS) * time.Millisecond},
		chain, fetcher, router, daemon.V1VerifyIdentity{Keeper: keeper, Operator: operator, Sign: rt.DispatchSigner()}, tx, records, slog.Default())
	if err != nil {
		return nil, err
	}
	rt.SetV1VerifyObserver(engine.ObserveEvent)
	return &v1VerifyPath{engine: engine, keeper: keeper, operator: operator, reference: v.Reference, log: slog.Default()}, nil
}

// newV1StepComputer builds the step-sampled recompute from the configured
// step checker (verifier.audit.checker and more_checkers), or nil when this
// node has none (its image tasks are then this node's own failure, never a
// report).
func newV1StepComputer(cfg config.Config, chain daemon.V1VerifyChain, keeper daemon.V1VerifyKeeper) (*v1verify.StepComputer, error) {
	primary := cfg.Verifier.Audit.Checker
	if !primary.Enabled() || strings.TrimSpace(primary.RegistryFile) == "" {
		return nil, nil
	}
	type held struct {
		registry imgvid.Registry
		checker  *imgvid.Checker
	}
	var all []held
	for _, c := range append([]config.CheckerConfig{primary}, cfg.Verifier.Audit.MoreCheckers...) {
		registry, err := daemon.LoadDiffusionRegistry(c.RegistryFile, c.RegistrySHA256)
		if err != nil {
			return nil, err
		}
		all = append(all, held{registry: registry, checker: newChecker(c)})
	}
	store := daemon.DiffusionPanelStore{Dir: filepath.Join(primary.WorkDir, "v1-material"), LoraCacheBytes: cfg.Verifier.Audit.LoraCacheBytes}
	decide := func(ctx context.Context, task imgvid.PanelTask, m imgvid.Material) (imgvid.Vote, error) {
		for _, h := range all {
			if _, err := h.registry.EntryForRegistration(task.RegistrationHash); err == nil {
				return imgvid.Decide(ctx, task, h.registry, m, store, h.checker)
			}
		}
		return imgvid.Vote{}, fmt.Errorf("%w: %s", imgvid.ErrRegistrationNotHeld, task.RegistrationHash)
	}
	return &v1verify.StepComputer{Decide: decide, Seeds: chain, Profiles: chain}, nil
}

// run waits until the chain allows this node to verify, then drives the
// engine. A Worker-locked node returns at once: it never verifies V1 tasks.
func (p *v1VerifyPath) run(ctx context.Context) error {
	if p == nil {
		return nil
	}
	for {
		allowed, role, err := daemon.V1VerifyRoleAllowed(ctx, p.keeper, p.operator, p.reference)
		switch {
		case err == nil && allowed:
			p.log.Info("V1 Verifier path started", "operator", p.operator, "role", role, "reference", p.reference)
			// The role lock is re-read at every block: a switch away from
			// VERIFIER stops the path at once (LEAD_DECISIONS 第 4 条).
			runCtx, cancel := context.WithCancel(ctx)
			lost := make(chan string, 1)
			go func() {
				role := daemon.WatchV1VerifyRole(runCtx, p.keeper, p.operator, p.reference, 500*time.Millisecond)
				if role != "" {
					p.engine.Stop() // no more chain events are taken
				}
				lost <- role
				cancel() // the engine returns once its context ends
			}()
			err := p.engine.Run(runCtx)
			cancel()
			if role := <-lost; role != "" && ctx.Err() == nil {
				p.log.Warn("V1 Verifier path stopped: the chain no longer locks this operator to the Verifier role", "role", role)
			}
			return err
		case err == nil && role == "SERVICE_ROLE_LOCK_V1_WORKER":
			p.log.Warn("v1_verify is on but the chain locks this operator to the Worker role: the V1 Verifier path does not run")
			return nil
		case err != nil:
			p.log.Warn("v1_verify: read the role lock", "error", err)
		default:
			p.log.Info("v1_verify: waiting for the Verifier role lock (MsgSwitchServiceRoleLock) before taking V1 seats", "role", role)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(30 * time.Second):
		}
	}
}

func v1VerifyRunners(p *v1VerifyPath) []runtimeRunner {
	if p == nil {
		return nil
	}
	return []runtimeRunner{p.run}
}
