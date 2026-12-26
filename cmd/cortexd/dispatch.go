package main

import (
	"context"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/evidence"
	"github.com/TrueOpen/cortex/internal/observability"
	"github.com/TrueOpen/cortex/internal/txclient"
	"github.com/TrueOpen/cortex/internal/worker"
)

// wireDispatchRunnerConfig points the TaskRunner at the runtime's Builder
// streams: the Verifier FrameSender and NoticeSender are the fan-out over
// the active streams (S7), and the dispatch effects and lease release go
// through a link the plane binds before any runner starts (S5, S6, S8).
func wireDispatchRunnerConfig(cfg *daemon.TaskRunnerConfig, rt *daemon.Runtime) *daemon.DispatchLink {
	if rt == nil || rt.Dispatch == nil {
		return nil
	}
	link := daemon.NewDispatchLink()
	cfg.VerifierSender, cfg.VerifyNotices = rt.Dispatch.Fanout(), rt.Dispatch.Fanout()
	cfg.DispatchRecords, cfg.DispatchEvents, cfg.ReleaseDispatchLease = link, link, link.ReleaseTaskLease
	cfg.ReleaseFailedInferLease = link.ReleaseFailedInferLease
	cfg.StoreDispatchReceipt = link.StoreReceipt
	cfg.TaskBuilders = rt.SelectedTaskBuilders
	if r, ok := rt.Dependencies.Keeper.(chainclient.VerifyCommitReader); ok {
		cfg.VerifyCommitReader = r
	}
	return link
}

// wireReleaseSlotAtDelivery turns on diffusion.release_slot_at_delivery for
// the runner: diffusion deliveries are held in memory and a delivered order's
// lease is marked finishing through the link, so its slot is offered again
// while its receipt path finishes. The release is noted in
// <diffusion.state_dir>/held-deliveries (no file bytes), so a restart in the
// middle of that tail still finishes the order off the slot. The plane bounds
// the finishing leases with the same configuration (newDispatchPlane). Off,
// or on a node without dispatch or without diffusion, nothing changes.
func wireReleaseSlotAtDelivery(runnerCfg *daemon.TaskRunnerConfig, cfg config.Config, link *daemon.DispatchLink) error {
	if link == nil || runnerCfg.Diffusion == nil || finishingCapacity(cfg) == 0 {
		return nil
	}
	dir := filepath.Join(cfg.Diffusion.StateDir, "held-deliveries")
	held, err := worker.OpenHeldDeliveries(cfg.Diffusion.HeldDeliveryBytes(), dir)
	if err != nil {
		return fmt.Errorf("diffusion.release_slot_at_delivery: %w", err)
	}
	runnerCfg.HeldDeliveries = held
	runnerCfg.MarkDispatchLeaseFinishing = link.MarkLeaseFinishing
	slog.Info("diffusion.release_slot_at_delivery is on: a delivered order's slot is offered again while its receipt path finishes",
		"finishing_capacity", finishingCapacity(cfg), "held_delivery_max_bytes", cfg.Diffusion.HeldDeliveryBytes(),
		"release_notes", dir)
	return nil
}

// finishingCapacity is the dispatch plane's finishing lease bound: 0 unless a
// diffusion node turned release_slot_at_delivery on.
func finishingCapacity(cfg config.Config) uint32 {
	if !cfg.Diffusion.Enabled() || cfg.AuditOnly() {
		return 0
	}
	return cfg.Diffusion.FinishingCapacity(cfg.ModelManagement.MaxConcurrency)
}

func newDispatchPlane(cfg config.Config, rt *daemon.Runtime, runner *daemon.TaskRunner, ev *evidence.Store, diffusion *daemon.DiffusionWorker) (*daemon.DispatchPlane, error) {
	chain, ok := rt.Dependencies.Keeper.(daemon.DispatchPlaneChain)
	if !ok {
		return nil, fmt.Errorf("dispatch.builders needs a Keeper client that serves the Phase 1 dispatch reads")
	}
	profiles, err := cfg.LocalIdentity.ModelProfiles()
	if err != nil {
		return nil, err
	}
	// Without tx.enabled the node has no direct transaction path: claims,
	// receipt rescues and omission challenges are not submitted (config
	// accepts a real-mode node without one).
	var submitter func() (txclient.Client, string)
	if cfg.Tx.Enabled {
		submitter = rt.WorkloadSubmitter
	} else {
		slog.Warn("dispatch is configured but tx.enabled is false: compensation claims, receipt rescue and omission challenges are off on this node",
			"builders", cfg.Dispatch.AllBuilders())
	}
	var pause *daemon.ChainPause
	if cfg.Dispatch.HonourChainPause {
		reader, ok := rt.Dependencies.Keeper.(daemon.WorkerQuotaReader)
		if !ok {
			return nil, fmt.Errorf("dispatch.honour_chain_pause needs a Keeper client that reads the Worker quota")
		}
		pause = daemon.NewChainPause(reader, cfg.LocalIdentity.OperatorAddress,
			time.Duration(cfg.Dispatch.ChainPauseRefreshMS)*time.Millisecond, nil, slog.Default())
	}
	// An audit-only node has no engine and so no concurrency setting; the
	// lease ledger still needs a size, and no lease is ever taken (every offer
	// is refused).
	capacity := cfg.ModelManagement.MaxConcurrency
	if cfg.AuditOnly() && capacity == 0 {
		capacity = 1
	}
	panel, err := newPanelHandraiser(cfg, rt)
	if err != nil {
		return nil, err
	}
	return daemon.NewDispatchPlane(context.Background(), daemon.DispatchPlaneConfig{
		Streams: rt.Dispatch, Runner: runner, Evidence: ev, Store: rt.Store,
		ChainID: cfg.ChainID, Operator: cfg.LocalIdentity.OperatorAddress, FeeDenom: cfg.Tx.FeeDenom,
		Profiles: profiles, Dispatch: cfg.Dispatch, Capacity: capacity, FinishingCapacity: finishingCapacity(cfg),
		Local: rt.HandraiseLocal(), Anchor: daemon.AnchorProberOf(rt.Dependencies.Model), AnchorAdmission: rt.AnchorAdmission(), ChainPause: pause,
		Panel: panel, AuditOnly: cfg.AuditOnly(), Diffusion: diffusion,
		CapabilityGate: rt.CapabilityGate, ProfileSpecs: rt.ProfileGates, AuditMaterial: cfg.AuditMaterial.Enabled,
		MaterialRoom: rt.AuditMaterialRoom(), MaterialReservationGraceBlocks: cfg.AuditMaterial.WithDefaults().ReservationGraceBlocks,
		Sign: rt.DispatchSigner(), Submitter: submitter,
		HandraiseChain: chain, DispatchChain: chain, VerifierChain: chain, OmissionChain: chain,
		Rosters: rt.DispatchRosters(),
	})
}

// registerDispatchHealth adds the stream rows before any readiness lands:
// per-Builder rows optional, the aggregate row gating /readyz (S9 Q4).
func registerDispatchHealth(health *observability.Health, rt *daemon.Runtime) {
	if health == nil || rt == nil || rt.Dispatch == nil {
		return
	}
	for _, s := range rt.Dispatch.Statuses() {
		health.RegisterDependency(s.Name, s.Name == daemon.DependencyDispatchStreams)
	}
}

// newPanelHandraiser builds the answer to OPEN_VERIFY for Verifier panel rounds
// of anchor audits, or nil when the audit capability is off. It needs the
// Builder streams, the chain's candidate window and the node's service key:
// no model service.
func newPanelHandraiser(cfg config.Config, rt *daemon.Runtime) (*daemon.PanelHandraiser, error) {
	if !cfg.Verifier.Audit.Enabled {
		return nil, nil
	}
	members, ok := rt.Dependencies.Keeper.(daemon.PanelMemberReader)
	if !ok {
		return nil, fmt.Errorf("verifier.audit needs a Keeper client that reads the Verifier candidate window")
	}
	keys, ok := rt.Dependencies.Keeper.(daemon.VerifierStreamChain)
	if !ok || rt.Dispatch == nil {
		return nil, fmt.Errorf("verifier.audit needs the node's service key on chain and its Builder streams (dispatch.builders)")
	}
	operator := cfg.LocalIdentity.OperatorAddress
	fit, err := newPanelFit(cfg, rt)
	if err != nil {
		return nil, err
	}
	panelCap := rt.EnsurePanelCapacity(cfg.Verifier.Audit)
	ordersReader, _ := rt.Dependencies.Keeper.(daemon.DiffusionOrderChain)
	return daemon.NewPanelHandraiser(daemon.PanelHandraiserConfig{
		ChainID: cfg.ChainID, Operator: operator, Members: members,
		// The node's own current service key, from one committed read.
		Binding: func(ctx context.Context) (uint64, error) {
			key, _, err := keys.CommittedCurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, operator)
			if err != nil {
				return 0, err
			}
			if key.Status != "ACTIVE" {
				return 0, fmt.Errorf("this node's service key is %s", key.Status)
			}
			return key.AuthorizationNonce.Uint64(), nil
		},
		Sign: rt.DispatchSigner(), Sender: rt.Dispatch.Fanout(), Capacity: panelCap, Fit: fit,
		Ready:          rt.LastWorkloadReady,
		CapabilityGate: rt.CapabilityGate, ProfileSpecs: rt.ProfileGates,
		CurrentHeight: func(ctx context.Context) uint64 {
			if h := rt.ChainTipHeight(); h > 0 {
				return h
			}
			if rt.Dependencies.Keeper != nil {
				if h, err := rt.Dependencies.Keeper.ChainHeight(ctx); err == nil {
					return h
				}
			}
			return 0
		},
		WorkUnits: func(ctx context.Context, taskID string, _ []byte, _ uint32) uint64 {
			if ordersReader != nil {
				if facts, err := ordersReader.DiffusionOrderFacts(ctx, taskID); err == nil && facts.WorkUnits > 0 {
					return facts.WorkUnits
				}
			}
			return daemon.DefaultCandidatePanelVerifyWorkUnits
		},
		Logger: slog.Default(),
	})
}

// newPanelFit is the hand-raiser's check that this node can judge a round in
// time: a diffusion round needs a checker registration that holds its
// profile and an estimated check that fits the commit phase. Nil (every round
// raised) when the Keeper client cannot answer the reads it needs.
func newPanelFit(cfg config.Config, rt *daemon.Runtime) (daemon.PanelFit, error) {
	profiles, okProfiles := rt.Dependencies.Keeper.(daemon.KeeperProfileReader)
	orders, okOrders := rt.Dependencies.Keeper.(daemon.DiffusionOrderChain)
	windows, okWindows := rt.Dependencies.Keeper.(daemon.PanelWindowReader)
	if !okProfiles || !okOrders || !okWindows {
		slog.Warn("verifier.audit: the Keeper client cannot read profiles, orders and panel windows; panel hand-raises are not checked against this node's checkers")
		return nil, nil
	}
	judge, err := newDiffusionJudge(cfg, rt)
	if err != nil {
		return nil, err
	}
	poll := time.Duration(cfg.Verifier.Audit.PollMS) * time.Millisecond
	if poll <= 0 {
		poll = auditduty.DefaultPollEvery
	}
	fit := daemon.DiffusionPanelFit{
		Profiles: daemon.NewRegisteredProfileCache(profiles), Orders: orders, Windows: windows,
		Interval: rt.EnsurePanelCapacity(cfg.Verifier.Audit).BlockInterval, FallbackInterval: time.Duration(cfg.Verifier.Audit.BlockIntervalMS) * time.Millisecond,
		Poll: poll,
	}
	if judge != nil {
		fit.Checks = judge
	}
	return fit, nil
}
