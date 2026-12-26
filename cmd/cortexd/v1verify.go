package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/modelmanifest"
	"github.com/TrueOpen/cortex/internal/modelservice"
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
	// maxConcurrent is v1_verify.max_concurrent (checked against the chain).
	maxConcurrent int
	log           *slog.Logger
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
	fetcher.RPCTimeout = time.Duration(v.DownloadRPCTimeoutMS) * time.Millisecond
	fetcher.DownloadHosts, fetcher.AllowPrivateHosts = v.DownloadHosts, v.AllowPrivateDownloadHosts
	tx := daemon.V1VerifyTx{Runtime: rt, WorkloadSerial: &sync.Mutex{}, ReferenceSerial: &sync.Mutex{}}
	if v.Reference {
		if v.UseServiceKeyForReferenceVerdict() {
			tx.ReferenceUseServiceKey = true
		} else {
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
	}
	billing, err := newV1TextBilling(v, rt)
	if err != nil {
		return nil, err
	}
	billing.BilledInputTokens = chain.BilledInputTokens
	router := v1verify.Router{Text: v1verify.TextComputer{Model: rt.Dependencies.Model, Profiles: chain,
		ModelServiceID: cfg.LocalIdentity.ModelServiceID, Billing: billing}}
	if step, err := newV1StepComputer(cfg, rt, chain, keeper); err != nil {
		return nil, err
	} else if step != nil {
		router.Step = *step
	}
	blockIntervalMS := cfg.Verifier.Audit.BlockIntervalMS
	if blockIntervalMS == 0 {
		blockIntervalMS = cfg.Diffusion.BlockIntervalMS
	}
	records := v1verify.NewRecords(rt.Store, func(err error) bool { return errors.Is(err, store.ErrNotFound) })
	engine, err := v1verify.New(v1verify.Config{ChainID: cfg.ChainID, Operator: operator, Reference: v.Reference,
		MaxConcurrent: v.MaxConcurrent, MaxDownloads: v.MaxDownloads, MaxDownloadsPerHolder: v.MaxDownloadsPerHolder, FetchRetry: v.FetchRetry, ReportAfterBlocks: v.ReportAfterBlocks,
		ReportMarginBlocks: v.ReportMarginBlocks, RevealWarnBlocks: v.RevealWarnBlocks, MaxBundleBytes: v.MaxBundleBytes,
		PollEvery: time.Duration(v.PollIntervalMS) * time.Millisecond, ReconcileEvery: time.Duration(v.ReconcileIntervalMS) * time.Millisecond,
		BlockInterval: time.Duration(blockIntervalMS) * time.Millisecond,
		PollerCursor:  rt.KeeperCursorHeight, LowBalance: lowBalance(rt, keeper)},
		chain, fetcher, router, daemon.V1VerifyIdentity{Keeper: keeper, Operator: operator, Sign: rt.DispatchSigner()}, tx, records, slog.Default())
	if err != nil {
		return nil, err
	}
	rt.SetV1VerifyObserver(engine.ObserveEvent)
	return &v1VerifyPath{engine: engine, keeper: keeper, operator: operator, reference: v.Reference, maxConcurrent: v.MaxConcurrent, log: slog.Default()}, nil
}

// v1JudgeHolder is the V1 judgeability check, nil when v1_verify is off.
type v1JudgeHolder struct{ judge *daemon.V1Judge }

// newV1Judge builds the judgeability check of the configured profiles and
// makes it part of readiness (round 2, N3 and N7).
func newV1Judge(cfg config.Config, rt *daemon.Runtime) (v1JudgeHolder, error) {
	v := cfg.V1Verify
	if !v.Enabled || rt == nil {
		return v1JudgeHolder{}, nil
	}
	keeper, ok := rt.Dependencies.Keeper.(daemon.V1VerifyKeeper)
	if !ok {
		return v1JudgeHolder{}, fmt.Errorf("v1_verify needs a Keeper client that reads the V1 audit material, task facts and service keys")
	}
	profiles, err := cfg.LocalIdentity.ModelProfiles()
	if err != nil {
		return v1JudgeHolder{}, err
	}
	billing, err := newV1TextBilling(v.WithDefaults(), rt)
	if err != nil {
		return v1JudgeHolder{}, err
	}
	j := &daemon.V1Judge{Keeper: keeper, Profiles: profiles, Tokenizer: billing.Tokenizer != nil,
		OrderWorkUnits: daemon.V1VerifyChain{Keeper: keeper}.ServesWorkUnits(), ChatTemplate: v1ChatTemplate(v, rt)}
	primary := cfg.Verifier.Audit.Checker
	if primary.Enabled() && strings.TrimSpace(primary.RegistryFile) != "" {
		var registries []imgvid.Registry
		for _, c := range append([]config.CheckerConfig{primary}, cfg.Verifier.Audit.MoreCheckers...) {
			reg, rErr := daemon.LoadDiffusionRegistry(c.RegistryFile, c.RegistrySHA256)
			if rErr != nil {
				return v1JudgeHolder{}, rErr
			}
			registries = append(registries, reg)
		}
		j.StepRegistration = func(registrationHash string) bool {
			for _, reg := range registries {
				if _, _, rErr := reg.VerifyRegistrationHash(registrationHash); rErr == nil {
					return true
				}
			}
			return false
		}
	} else {
		j.StepRegistration = func(string) bool { return false }
	}
	if billing.Spec != nil {
		j.BillingSpec = func(modelID string, version uint32) bool {
			_, ok := billing.Spec(modelID, version)
			return ok
		}
	}
	rt.SetV1VerifyReadiness(j.Readiness)
	return v1JudgeHolder{judge: j}, nil
}

// model is the per-model judgeability question of the support renewer.
func (h v1JudgeHolder) model() func(context.Context, string) error {
	if h.judge == nil {
		return nil
	}
	return h.judge.Model
}

// excluded names the configured models a daily support confirmation leaves
// out: those this node cannot judge. Any other error refuses the
// confirmation for this tick.
func (h v1JudgeHolder) excluded(models []string) func(context.Context) (map[string]bool, error) {
	if h.judge == nil {
		return nil
	}
	return func(ctx context.Context) (map[string]bool, error) {
		out := map[string]bool{}
		for _, m := range models {
			err := h.judge.Model(ctx, m)
			switch {
			case err == nil:
			case errors.Is(err, v1verify.ErrNotJudgeable):
				out[m] = true
			default:
				return nil, err
			}
		}
		return out, nil
	}
}

// withdraw sends MsgWithdrawModelSupport for the model under this node's
// service address (CHAINFIX1 K): the chain stops drawing this node for it at
// once.
func (h v1JudgeHolder) withdraw(cfg config.Config, rt *daemon.Runtime) func(context.Context, string) error {
	if h.judge == nil || rt == nil {
		return nil
	}
	return daemon.V1WithdrawSupport(rt, cfg.LocalIdentity.OperatorAddress)
}

// v1ChatTemplate reads the chat template of a profile: the operator's file
// for the model (v1_verify.chat_template_files) or the manifest-pinned one.
func v1ChatTemplate(v config.V1VerifyConfig, rt *daemon.Runtime) func(context.Context, chainclient.CurrentModelProfileSnapshot) (string, error) {
	return func(ctx context.Context, p chainclient.CurrentModelProfileSnapshot) (string, error) {
		if path, ok := v.ChatTemplateFiles[strings.ToLower(p.Profile.ModelID)]; ok {
			body, err := os.ReadFile(path)
			if err != nil {
				return "", err
			}
			return modelmanifest.ExtractChatTemplate(filepath.Base(path), body)
		}
		if rt.Dependencies.Manifests == nil {
			return "", errors.New("no model manifest fetcher")
		}
		return rt.Dependencies.Manifests.ChatTemplate(ctx, p.Profile)
	}
}

func (h v1JudgeHolder) supportGate() func(context.Context, string) error {
	if h.judge == nil {
		return nil
	}
	return h.judge.SupportGate
}

// newV1TextBilling builds the text billing check (C6 §3.2): the model
// service's tokenizer and the billing template specs of v1_verify.billing_spec_dir.
func newV1TextBilling(v config.V1VerifyConfig, rt *daemon.Runtime) (v1verify.TextBilling, error) {
	var b v1verify.TextBilling
	if tok, ok := rt.Dependencies.Model.(modelservice.OrderInputTokenizer); ok {
		b.Tokenizer = tok
	} else {
		slog.Default().Warn("v1_verify: the model service cannot tokenize order input; V1 text tasks will not be verified by this node (this node's failure, never a report)")
	}
	if dir := strings.TrimSpace(v.BillingSpecDir); dir != "" {
		loaded, err := dispatch.LoadBillingTemplateSpecsFromDir(dir)
		if err != nil {
			return b, fmt.Errorf("v1_verify.billing_spec_dir: %w", err)
		}
		for _, skipped := range loaded.Skipped {
			slog.Default().Warn("v1_verify: billing template spec skipped", "path", skipped.Path, "model", skipped.ModelID, "reason", skipped.Reason)
		}
		b.Spec = func(modelID string, version uint32) (*dispatch.BillingTemplateSpecV1, bool) {
			for _, p := range loaded.Profiles {
				// The shipped specs name the model 0x-prefixed (deploy/billing-specs); the
				// callers pass the bare 64-hex id. Compare the ids, not their spellings.
				if strings.EqualFold(strings.TrimPrefix(p.ModelID, "0x"), strings.TrimPrefix(modelID, "0x")) && p.ProfileVersion == version {
					spec := p.Spec
					return &spec, true
				}
			}
			if loaded.Default != nil {
				spec := *loaded.Default
				return &spec, true
			}
			return nil, false
		}
	}
	return b, nil
}

// lowBalance is the service-address balance alarm, when the Keeper client
// reads bank balances.
func lowBalance(rt *daemon.Runtime, keeper daemon.V1VerifyKeeper) func(context.Context) (string, bool, error) {
	bank, ok := keeper.(daemon.BalanceReader)
	if !ok {
		return nil
	}
	return daemon.V1VerifyLowBalance(rt, bank)
}

// verifierCapacityReader reads the operator's registered Verifier capacity.
type verifierCapacityReader interface {
	VerifierCapacity(ctx context.Context, operatorAddress string) (uint32, error)
}

// checkCapacity compares v1_verify.max_concurrent with the capacity the
// chain registered for this operator (MsgSetVerifierCapacity): the chain may
// seat this node on that many tasks at once (round 1, 问题 22).
func (p *v1VerifyPath) checkCapacity(ctx context.Context) {
	r, ok := p.keeper.(verifierCapacityReader)
	if !ok {
		return
	}
	capacity, err := r.VerifierCapacity(ctx, p.operator)
	if err != nil {
		p.log.Warn("v1_verify: read the registered Verifier capacity", "error", err)
		return
	}
	if capacity > 0 && int(capacity) > p.maxConcurrent {
		p.log.Warn("v1_verify: the chain may seat this node on more tasks than v1_verify.max_concurrent recomputes at once; seats queue and may miss their deadline",
			"registered_capacity", capacity, "max_concurrent", p.maxConcurrent)
	}
}

// newV1StepComputer builds the step-sampled recompute from the configured
// step checker (verifier.audit.checker and more_checkers), or nil when this
// node has none (its image tasks are then this node's own failure, never a
// report).
func newV1StepComputer(cfg config.Config, rt *daemon.Runtime, chain daemon.V1VerifyChain, keeper daemon.V1VerifyKeeper) (*v1verify.StepComputer, error) {
	primary := cfg.Verifier.Audit.Checker
	if !primary.Enabled() || strings.TrimSpace(primary.RegistryFile) == "" {
		return nil, nil
	}
	type held struct {
		registry imgvid.Registry
		checker  *imgvid.Checker
	}
	var all []held
	localCatalog, err := imgvid.LoadMM7LoraCatalog(cfg.V1Verify.LocalLoraCatalogPath)
	if err != nil {
		return nil, fmt.Errorf("v1_verify.local_lora_catalog_path: %w", err)
	}
	voiceRefDir := strings.TrimSpace(cfg.V1Verify.LocalVoiceRefDir)
	for _, c := range append([]config.CheckerConfig{primary}, cfg.Verifier.Audit.MoreCheckers...) {
		registry, err := daemon.LoadDiffusionRegistry(c.RegistryFile, c.RegistrySHA256)
		if err != nil {
			return nil, err
		}
		chk := newChecker(c)
		chk.VoiceRefDir = voiceRefDir
		all = append(all, held{registry: registry, checker: chk})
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
	step := &v1verify.StepComputer{Decide: decide, Profiles: chain}
	if chain.ServesWorkUnits() {
		step.WorkUnits = chain.WorkUnits // the order's W (CHAINFIX1 G6)
	}
	// LoRA files and MediaCAS assets come from local whitelisted LoRA catalogs/dirs
	// first when configured, then from the Task Builders' stores (round 1, 问题 4).
	// Speech order W comes from chain.WorkUnits (QueryV1TaskBillingInputs, CHAINFIX1 G6).
	var baseExtra v1verify.ExtraMaterial
	if orders, ok := keeper.(daemon.DiffusionOrderChain); ok {
		spoolDir := strings.TrimSpace(cfg.ADR0047.MediaCAS.SpoolDir)
		if spoolDir == "" {
			spoolDir = filepath.Join(primary.WorkDir, "v1-cas-spool")
		}
		material := daemon.NewDiffusionPanelMaterial(daemon.DiffusionPanelConfig{
			Chain: orders, Builders: rt.SelectedTaskBuilders, Endpoints: rt.BuilderEndpoints, TaskData: rt.Dependencies.TaskData,
			Auth: rt.TaskDataAuth, SpoolDir: spoolDir, MediaCAS: rt.MediaCAS,
			Transport: builderclient.TaskDataTransport{AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor, DowngradeEndpointTLS: cfg.Nexus.DowngradeDescriptorTLS},
		})
		baseExtra = func(taskID, worker string) imgvid.Material { return material.Material(taskID, worker, "", "") }
	}
	step.Extra = daemon.WrapWithLocalLoraMaterial(baseExtra, cfg.V1Verify.LocalLoraDir, localCatalog)
	return step, nil
}

// run waits until the chain allows this node to verify, then drives the
// engine. A Worker-locked node returns at once: it never verifies V1 tasks.
func (p *v1VerifyPath) run(ctx context.Context) error {
	if p == nil {
		return nil
	}
	lastRole := ""
	for {
		allowed, role, err := daemon.V1VerifyRoleAllowed(ctx, p.keeper, p.operator, p.reference)
		switch {
		case err == nil && allowed:
			p.log.Info("V1 Verifier path started", "operator", p.operator, "role", role, "reference", p.reference)
			p.checkCapacity(ctx)
			lost, err := p.runWhileAllowed(ctx)
			if err != nil || ctx.Err() != nil {
				return err
			}
			p.log.Warn("V1 Verifier path stopped: the chain no longer locks this operator to the Verifier role; it restarts if the lock comes back", "role", lost)
			lastRole = lost
			continue
		case err != nil:
			p.log.Warn("v1_verify: read the role lock", "error", err)
		case role != lastRole:
			// Logged once per role; the lock is re-read every second so a
			// switch to VERIFIER starts the path without a restart (round 1,
			// 问题 15).
			if role == "SERVICE_ROLE_LOCK_V1_WORKER" {
				p.log.Warn("v1_verify is on but the chain locks this operator to the Worker role: the V1 Verifier path waits for a switch")
			} else {
				p.log.Info("v1_verify: waiting for the Verifier role lock (MsgSwitchServiceRoleLock) before taking V1 seats", "role", role)
			}
			lastRole = role
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(time.Second):
		}
	}
}

// runWhileAllowed runs the engine until the chain's role lock no longer
// allows it (re-read at every block: LEAD_DECISIONS 第 4 条) or ctx ends. It
// returns the role that stopped it.
func (p *v1VerifyPath) runWhileAllowed(ctx context.Context) (string, error) {
	p.engine.Resume()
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
	return <-lost, err
}

func v1VerifyRunners(p *v1VerifyPath) []runtimeRunner {
	if p == nil {
		return nil
	}
	return []runtimeRunner{p.run}
}
