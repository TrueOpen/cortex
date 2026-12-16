package main

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/verifier"
)

// newAuditDuty builds the audit capability, or returns nil when it is off. It
// refuses a machine that holds a block producer's key material.
//
// The node takes the panel rounds the chain assigns to it, hands them to the
// local Verifier program through the spool, and commits to and reveals the
// verdict the program writes there, signed with its service key: the logprob
// verification flow with a proof verdict as the result. The commit and the
// result leave through the exits of a logprob round (auditVerifier).
// The production Keeper client is what newAuditDuty asserts at run time; this
// keeps a missing method a build failure instead of a refusal at start.
var _ auditduty.Chain = (*chainclient.KeeperABCIClient)(nil)

func newAuditDuty(cfg config.Config, rt *daemon.Runtime, host auditduty.Host) (*auditduty.Runner, error) {
	audit := cfg.Verifier.Audit
	if !audit.Enabled {
		return nil, nil
	}
	if err := auditduty.RefuseIfBlockProducer(audit.NodeHomes, host); err != nil {
		return nil, err
	}
	chain, ok := rt.Dependencies.Keeper.(auditduty.Chain)
	if !ok {
		return nil, fmt.Errorf("verifier.audit needs a Keeper client that reads panel assignments, audit rows and task parameters")
	}
	keys, ok := rt.Dependencies.Keeper.(daemon.VerifierStreamChain)
	if !ok {
		return nil, fmt.Errorf("verifier.audit needs the node's service key on chain")
	}
	spool, err := auditduty.OpenSpool(audit.SpoolDir)
	if err != nil {
		return nil, err
	}
	judge, err := newDiffusionJudge(cfg, rt)
	if err != nil {
		return nil, err
	}
	panelCap := rt.EnsurePanelCapacity(audit)
	runnerCfg := auditduty.Config{
		ChainID: cfg.ChainID, Operator: cfg.LocalIdentity.OperatorAddress, Chain: chain, Spool: spool,
		Verifier:      auditVerifier(cfg, rt, keys),
		PollEvery:     time.Duration(audit.PollMS) * time.Millisecond,
		BlockInterval: time.Duration(audit.BlockIntervalMS) * time.Millisecond,
		Capacity:      panelCap, Logger: slog.Default(),
	}
	if judge != nil {
		runnerCfg.Judge = judge
	}
	runner, err := auditduty.NewRunner(runnerCfg)
	if err != nil {
		return nil, err
	}
	// The chain's reveal-phase event is how a committed Verifier learns that
	// the round moved on, as in a logprob round.
	rt.SetVerifyRoundObserver(runner.ObserveEvent)
	return runner, nil
}

// auditVerifier returns the Verifier that signs and delivers a panel round's
// commit and result for this node at the time of the call: the confirmed
// service address and its current authorization nonce, the service key as
// digest signer, and the two exits of a logprob round. The Task Builder relay
// is asked first when the node has one; the node's own transaction path (the
// SettlementManager of the logprob commit exit) is the other. A node with
// neither cannot put a commit on chain and says so.
func auditVerifier(cfg config.Config, rt *daemon.Runtime, keys daemon.VerifierStreamChain) auditduty.VerifierSource {
	operator := cfg.LocalIdentity.OperatorAddress
	sign := rt.DispatchSigner()
	feeCap := txclient.Coin{Amount: cfg.CommitExitFeeCap(), Denom: cfg.Tx.FeeDenom}
	if feeCap.Amount == 0 {
		feeCap.Amount = cfg.Tx.MaxFeeAmount
	}
	var builders daemon.PanelTaskBuilders
	if rt.SelectedTaskBuilders != nil {
		builders = rt.SelectedTaskBuilders.SelectedTaskBuilders
	}
	return func(ctx context.Context) (*verifier.Verifier, uint64, error) {
		serviceAddress, _ := rt.WorkloadIdentity()
		if serviceAddress == "" {
			return nil, 0, builderclient.Retryable(fmt.Errorf("the node's service identity is not confirmed yet: nothing can be signed for a panel round"))
		}
		key, _, err := keys.CommittedCurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, operator)
		if err != nil {
			return nil, 0, fmt.Errorf("read this node's service key: %w", err)
		}
		if key.Status != "ACTIVE" {
			return nil, 0, fmt.Errorf("this node's service key is %s", key.Status)
		}
		nonce := key.AuthorizationNonce.Uint64()
		vcfg := verifier.Config{
			VerifierAddress: operator, ChainID: cfg.ChainID,
			SignerAddress: serviceAddress, SignerKeyRef: cfg.LocalIdentity.ServiceKeyRef,
			Signer: signer.DigestSignerFunc(func(ctx context.Context, req signer.DigestRequest) ([]byte, error) {
				return sign(ctx, req.Digest)
			}),
			ServiceAuthorizationNonce: nonce,
			CommitRelay:               daemon.PanelCommitRelay(rt.VerifyCommitRelay, builders),
			ResultRelay:               daemon.PanelResultRelay(rt.VerifyResultRelay, builders),
		}
		if tx, address := rt.WorkloadSubmitter(); tx != nil && address == serviceAddress {
			manager := verifier.NewSettlementManager(verifier.SettlementConfig{
				VerifierAddress: operator, SubmitterAddress: serviceAddress, GasPayer: serviceAddress,
				Tx: tx, FeeCap: feeCap, CommitFeeCap: feeCap,
			})
			vcfg.CommitSubmitter, vcfg.ResultSubmitter = manager, manager
		}
		if vcfg.CommitRelay == nil && vcfg.CommitSubmitter == nil {
			return nil, 0, fmt.Errorf("no way to put a panel commit on chain: this node has neither a Task Builder relay (task-data plane) " +
				"nor a direct transaction path (tx.enabled with a signer that signs transactions)")
		}
		return verifier.New(vcfg), nonce, nil
	}
}

// newDiffusionJudge builds the node's own judge of diffusion panel rounds
// from verifier.audit.checker, or nil when the checker or its pinned registry
// is not configured (those rounds are then left to the spool program).
func newDiffusionJudge(cfg config.Config, rt *daemon.Runtime) (*auditduty.DiffusionJudge, error) {
	checker := cfg.Verifier.Audit.Checker
	if !checker.Enabled() {
		return nil, nil
	}
	if strings.TrimSpace(checker.RegistryFile) == "" {
		slog.Warn("verifier.audit.checker has no registry_file: diffusion rounds are left to the spool program")
		return nil, nil
	}
	registry, err := daemon.LoadDiffusionRegistry(checker.RegistryFile, checker.RegistrySHA256)
	if err != nil {
		return nil, err
	}
	orders, ok := rt.Dependencies.Keeper.(daemon.DiffusionOrderChain)
	if !ok {
		return nil, fmt.Errorf("verifier.audit.checker needs a Keeper client that reads a task's order and receipt")
	}
	profiles, ok := rt.Dependencies.Keeper.(daemon.KeeperProfileReader)
	if !ok {
		return nil, fmt.Errorf("verifier.audit.checker needs a Keeper client that reads profiles")
	}
	var more []auditduty.DiffusionChecker
	for _, extra := range cfg.Verifier.Audit.MoreCheckers {
		extraRegistry, err := daemon.LoadDiffusionRegistry(extra.RegistryFile, extra.RegistrySHA256)
		if err != nil {
			return nil, err
		}
		more = append(more, auditduty.DiffusionChecker{Registry: extraRegistry, Checker: newChecker(extra)})
	}
	spoolDir := strings.TrimSpace(cfg.ADR0047.MediaCAS.SpoolDir)
	if spoolDir == "" {
		spoolDir = filepath.Join(checker.WorkDir, "cas-spool")
	}
	return &auditduty.DiffusionJudge{
		More:     more,
		Order:    daemon.DiffusionPanelOrders{Chain: orders, Profiles: daemon.NewRegisteredProfileCache(profiles)},
		Registry: registry,
		Material: daemon.NewDiffusionPanelMaterial(daemon.DiffusionPanelConfig{
			Chain:      orders,
			Builders:   rt.SelectedTaskBuilders,
			Endpoints:  rt.BuilderEndpoints,
			TaskData:   rt.Dependencies.TaskData,
			Auth:       rt.TaskDataAuth,
			SpoolDir:  spoolDir,
			MediaCAS:  rt.MediaCAS,
			Transport: builderclient.TaskDataTransport{
				AllowInsecureEndpoint: cfg.Nexus.AllowInsecureDescriptor, DowngradeEndpointTLS: cfg.Nexus.DowngradeDescriptorTLS},
		}),
		Store:   daemon.DiffusionPanelStore{Dir: filepath.Join(checker.WorkDir, "material"), LoraCacheBytes: cfg.Verifier.Audit.LoraCacheBytes},
		Checker: newChecker(checker),
	}, nil
}

// newChecker is the checker program of one checker configuration, with its
// run estimate.
func newChecker(c config.CheckerConfig) *imgvid.Checker {
	checker := imgvid.NewChecker(c.Program, c.Args, c.RegistryDir, c.WorkDir)
	checker.Estimate = imgvid.CheckEstimate{Base: time.Duration(c.CheckTimeBaseMS) * time.Millisecond, WorkFactor: c.CheckTimeWorkFactor}
	checker.RegistrySHA256 = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(c.RegistrySHA256), "0x"))
	return checker
}

var _ daemon.DiffusionOrderChain = (*chainclient.KeeperABCIClient)(nil)
var _ daemon.DiffusionAuditChain = (*chainclient.KeeperABCIClient)(nil)
