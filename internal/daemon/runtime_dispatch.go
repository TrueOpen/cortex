package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync/atomic"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
)

// WorkloadSubmitter returns the workload Tx client with the service address
// it signs as, read under one lock: a claim, rescue or challenge names as
// submitter exactly the address that broadcasts it (S6). Inactive: nil, "".
func (r *Runtime) WorkloadSubmitter() (txclient.Client, string) {
	if r == nil {
		return nil, ""
	}
	r.workloadMu.RLock()
	defer r.workloadMu.RUnlock()
	if r.WorkloadTx == nil || r.ServiceAddress == "" {
		return nil, ""
	}
	return r.WorkloadTx, r.ServiceAddress
}

// LastWorkloadReady is the last CheckWorkloadReadiness verdict: chain view,
// identity and signer proof, store write probe (CD §5.1 H1, §4.2.2).
func (r *Runtime) LastWorkloadReady() bool { return r != nil && r.lastReady.Load() }

// ChainTipHeight is the latest chain height the poller observed; 0 before.
func (r *Runtime) ChainTipHeight() uint64 {
	p, ok := r.chainProgressSnapshot()
	if !ok {
		return 0
	}
	return p.ChainHeight
}

// DispatchSigner signs dispatch digests as the current service key.
func (r *Runtime) DispatchSigner() dispatchwire.DigestSigner {
	return func(ctx context.Context, d [32]byte) ([]byte, error) {
		address, _ := r.WorkloadIdentity()
		if address == "" || r.signingClient == nil {
			return nil, builderclient.Retryable(errors.New("workload is not active: no confirmed service key to sign as"))
		}
		return r.signingClient.SignDigest(ctx, signer.DigestRequest{KeyRef: r.cfg.LocalIdentity.ServiceKeyRef, ExpectedSignerAddress: address, Digest: codec.Hash(d)})
	}
}

// runtimeHandraiseLocal is the plane's HandraiseLocal; capacity comes from
// the lease ledger (WithLeaseSlots). The one drain control is the operator's
// intake gate (dispatch.intake_gate): node-wide, never per profile. Without
// it nothing drains (S9 Q10).
type runtimeHandraiseLocal struct{ rt *Runtime }

func (l runtimeHandraiseLocal) WorkloadReady(context.Context) bool { return l.rt.LastWorkloadReady() }
func (l runtimeHandraiseLocal) Draining() (bool, map[HandraiseProfile]bool) {
	return l.rt.IntakeGate().Draining(), nil
}

// FreeSlots reports only readiness: the count is the lease ledger's, which
// WithLeaseSlots consults only when this says ok. Answering false here would
// pin every standing handraise at free_slot_count 0.
func (l runtimeHandraiseLocal) FreeSlots(context.Context) (uint32, bool) {
	return 0, l.rt.LastWorkloadReady()
}
func (r *Runtime) HandraiseLocal() HandraiseLocal { return runtimeHandraiseLocal{rt: r} }

// AuditMaterialRoom is the room the V1 audit material plane holds for
// accepted orders; it holds nothing until the plane binds its key directory.
func (r *Runtime) AuditMaterialRoom() *AuditMaterialRoom {
	if r == nil {
		return nil
	}
	return &r.auditMaterialRoom
}

// AnchorAdmission is the node's one ADR-0040 admission gate, shared by the
// dispatch plane and /metrics; nil when dispatch.anchor_admission.file is
// unset.
func (r *Runtime) AnchorAdmission() *AnchorAdmission {
	if r == nil {
		return nil
	}
	r.anchorAdmissionOnce.Do(func() {
		r.anchorAdmission = NewAnchorAdmission(r.cfg.Dispatch.AnchorAdmission, nil, slog.Default())
	})
	return r.anchorAdmission
}

// IntakeGate is the operator's node-wide intake gate, shared by the dispatch
// plane and /metrics; nil when dispatch.intake_gate.file is unset.
func (r *Runtime) IntakeGate() *IntakeGate {
	if r == nil {
		return nil
	}
	r.intakeGateOnce.Do(func() {
		r.intakeGate = NewIntakeGate(r.cfg.Dispatch.IntakeGate, nil, slog.Default())
	})
	return r.intakeGate
}

// BindEngineGenerations publishes the diffusion Worker's count of generation
// requests out to its engine on /metrics.
func (r *Runtime) BindEngineGenerations(n *atomic.Int64) {
	if r != nil && n != nil {
		r.engineGenerations.Store(n)
	}
}

// EngineGenerations is how many generation requests this node has out to its
// diffusion engine now; ok is false when no diffusion Worker runs here.
func (r *Runtime) EngineGenerations() (n int64, ok bool) {
	if r == nil {
		return 0, false
	}
	c := r.engineGenerations.Load()
	if c == nil {
		return 0, false
	}
	return c.Load(), true
}

// PanelCapacity is the count of this node's open panel duties that holds back
// its panel hand-raises at verifier.audit.max_open_panel_duties and activates
// ADR-0047's 60% in-flight verification work-unit admission gate; nil when the
// audit capability is off.
func (r *Runtime) PanelCapacity() *auditduty.PanelCapacity {
	if r == nil || !r.cfg.Verifier.Audit.Enabled {
		return nil
	}
	return r.EnsurePanelCapacity(r.cfg.Verifier.Audit)
}

type rosterClient interface {
	GetDispatchRoster(ctx context.Context, endpoint string, req *nexusv1.GetDispatchRosterRequest) (*nexusv1.GetDispatchRosterResponse, error)
}

// rosterSource is the S8 DispatchRosterSource: the Builder's descriptor
// endpoint and pin, then IngressAPI.GetDispatchRoster.
type rosterSource struct {
	endpoints BuilderEndpointResolver
	client    rosterClient
}

func (s rosterSource) GetDispatchRoster(ctx context.Context, builder string, req *nexusv1.GetDispatchRosterRequest) (*nexusv1.GetDispatchRosterResponse, error) {
	ep, err := s.endpoints.ResolveBuilderEndpoint(ctx, builder)
	if err != nil {
		if builderclient.IsRetryable(err) || chainclient.IsRetryable(err) {
			// This node could not read the chain: not the Builder's miss.
			return nil, fmt.Errorf("%w: Builder %s descriptor: %w", ErrRosterSourceLocal, builder, err)
		}
		return nil, err // no or an invalid descriptor: the Builder's miss
	}
	if ep.Source != BuilderEndpointSourceDescriptor {
		return nil, fmt.Errorf("Builder %s endpoint came from %s; rosters are read from the on-chain descriptor only", builder, ep.Source)
	}
	return s.client.GetDispatchRoster(ep.PinnedContext(ctx), ep.Endpoint, req)
}

// DispatchRosters is the roster source, or nil when the task-data client
// cannot read rosters.
func (r *Runtime) DispatchRosters() DispatchRosterSource {
	c, ok := r.Dependencies.TaskData.(rosterClient)
	if !ok || r.BuilderEndpoints == nil {
		return nil
	}
	return rosterSource{endpoints: r.BuilderEndpoints, client: c}
}

func newRuntimeDispatchStreams(cfg config.Config, r *Runtime) (*DispatchStreams, error) {
	keys, ok := r.Dependencies.Keeper.(builderServiceKeyReader)
	if !ok {
		return nil, fmt.Errorf("dispatch.builders needs a Keeper client that reads current service keys")
	}
	if r.BuilderEndpoints == nil {
		return nil, fmt.Errorf("dispatch.builders needs the on-chain Builder descriptor resolver")
	}
	var members builderMembership
	if r.builderMembers != nil {
		members = r.builderMembers
	}
	return NewDispatchStreams(DispatchStreamsConfig{
		ChainID: cfg.ChainID, Operator: cfg.LocalIdentity.OperatorAddress,
		Builders: cfg.Dispatch.Builders, Retiring: cfg.Dispatch.RetiringBuilders, Stream: cfg.Dispatch.Stream,
		Endpoints: r.BuilderEndpoints, Members: members, HTTP: builderclient.NewDispatchStreamHTTPClient(),
		Downgrade: cfg.Nexus.DowngradeDescriptorTLS, Keys: keys, Sign: r.DispatchSigner(),
		Height: r.ChainTipHeight, Store: r.Store, InlineInputMaxBytes: cfg.Dispatch.InlineInputMaxBytes,
	})
}
