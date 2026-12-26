package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/auditduty"
	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/nodewire"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// A Verifier panel round of an anchor audit is one more verify round of the
// task: round 1 of an anchor-only task has no Verifier, the first panel is
// round 2, and every later round (retry, re-audit) takes the next number. The
// Builder opens it with an ordinary OPEN_VERIFY that names that round, and a
// node with the audit capability answers with an ordinary VerifierHandraiseV1.
//
// PanelHandraiser is that answer. It is separate from the logprob Verifier
// path on purpose: a panel member recomputes nothing with a model, fetches
// nothing from the Builder and needs no local task record, so the hand-raise
// needs only the chain's candidate window (this node's slot in it) and the
// node's service key. A node with no model service can run it.
//
// What it does not decide: whether this node may serve (the audit capability,
// its bond, the separation from block producers). The chain's window lists
// only eligible members, so a node that is not in it sends nothing.

// PanelMemberReader reads this node's slot in a round's candidate window.
type PanelMemberReader interface {
	VerifierCandidateMember(ctx context.Context, taskID string, verifyRound uint32, operatorAddress string) (chainclient.VerifierCandidateMemberSnapshot, error)
}

// PanelHandraiseSender queues a signed hand-raise to the Builders.
type PanelHandraiseSender interface {
	SendVerifierHandraise(ctx context.Context, h *taskv1.VerifierHandraiseV1) error
}

// PanelHandraiserConfig is what a PanelHandraiser needs.
type PanelHandraiserConfig struct {
	ChainID  string
	Operator string
	Members  PanelMemberReader
	// Binding returns the node's current service_authorization_nonce.
	Binding func(ctx context.Context) (nonce uint64, err error)
	Sign    dispatchwire.DigestSigner
	Sender  PanelHandraiseSender
	// Every paces the retries of rounds whose window is not READY yet.
	Every time.Duration
	// Capacity holds the hand back while this node's open panel duties are at
	// verifier.audit.max_open_panel_duties (ADR-0046 decision 1: a node raises
	// its hand only for rounds it can verify within the vote window). A round
	// held back stays pending and is raised if a place frees before its window
	// closes. Nil admits every round.
	Capacity *auditduty.PanelCapacity
	// Fit, when set, is asked before a place is reserved: a round this node
	// holds no checker registration for, or whose check cannot finish inside
	// the commit phase, gets no hand-raise (audit 3 finding 2). Nil raises a
	// hand for every round the window lists this node in.
	Fit            PanelFit
	CapabilityGate *handraise.NodeCapabilityGate
	ProfileSpecs   map[string]handraise.ProfileSpec
	CurrentHeight  func(ctx context.Context) uint64
	WorkUnits      func(ctx context.Context, taskID string, modelID []byte, profileVersion uint32) uint64
	// Ready, when set, holds every hand back while it answers false: a node that is not ready
	// finishes the rounds it is in and joins no other. The round stays pending.
	Ready  func() bool
	Logger *slog.Logger
}

// firstPanelRound is the lowest verify round that is a panel round.
const firstPanelRound = 2

// maxPanelAttempts bounds the retries of a round whose window cannot be read.
const maxPanelAttempts = 600

// maxPanelPending bounds the rounds waiting for their window.
const maxPanelPending = 4096

// reopenClosedAttempts is how many passes a round that came back (a second
// OPEN_VERIFY for a round already answered) waits while the chain still shows
// a closed window: the Builder may have seen the chain's next candidate window
// before this node's view of the chain has.
const reopenClosedAttempts = 30

var errNotReadyForDuty = errors.New("this node is not ready: it takes no new duty")

type panelOpen struct {
	taskID, worker   string
	round            uint32
	modelID          []byte
	profileVersion   uint32
	outputHash       []byte
	inferReceiptHash []byte
	attempts         int
	arrived          uint64 // the order the rounds were announced in
	// heldBack is set once the round was held back at capacity, so that is
	// logged and counted once per round, not at every pass.
	heldBack bool
	// reopened is a round answered before and announced again; raisedWindow
	// is the candidate window this node already raised its hand in for it
	// ("" when it raised none), and sentWindow the window raised in now.
	reopened     bool
	raisedWindow string
	sentWindow   string
}

// panelWindowID names one candidate window of a round. A first panel round
// that could not form a panel gets a new window for the same round (a new
// handraise close height, slot list and snapshot), and a hand-raise is valid
// only in the window it names, so the hand-raise is per window, not per round.
func panelWindowID(member chainclient.VerifierCandidateMemberSnapshot) string {
	return fmt.Sprintf("%x/%d/%d/%d", []byte(member.CandidatePoolSnapshotID), member.Slot, member.SlotVersion, member.ExpiryHeight)
}

// PanelHandraiser answers OPEN_VERIFY for panel rounds.
type PanelHandraiser struct {
	cfg PanelHandraiserConfig
	log *slog.Logger

	mu      sync.Mutex
	pending map[string]*panelOpen
	arrived uint64
	// done holds the rounds answered, with the window raised in ("" for none).
	done map[string]string
}

// NewPanelHandraiser checks the configuration.
func NewPanelHandraiser(cfg PanelHandraiserConfig) (*PanelHandraiser, error) {
	if cfg.ChainID == "" || cfg.Operator == "" || cfg.Members == nil || cfg.Binding == nil || cfg.Sign == nil || cfg.Sender == nil {
		return nil, errors.New("panel handraiser: chain id, operator, window reader, service binding, signer and sender are required")
	}
	if cfg.Every <= 0 {
		cfg.Every = 2 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	return &PanelHandraiser{cfg: cfg, log: cfg.Logger.With("component", "panel-handraise"),
		pending: map[string]*panelOpen{}, done: map[string]string{}}, nil
}

func panelKey(taskID string, round uint32) string { return fmt.Sprintf("%s/%d", taskID, round) }

// IsPanelRound reports whether an OPEN_VERIFY names a panel round.
func IsPanelRound(m *nexusv1.OpenVerifyV1) bool { return m.GetVerifyRound() >= firstPanelRound }

// OpenVerify takes an OPEN_VERIFY for a panel round. The caller has checked the
// Builder's signature and binding. A malformed message is a permanent error; a
// well-formed one is remembered and answered by Step.
func (p *PanelHandraiser) OpenVerify(m *nexusv1.OpenVerifyV1) error {
	switch {
	case !IsPanelRound(m):
		return builderclient.Permanent(fmt.Errorf("OPEN_VERIFY verify_round %d is not a panel round", m.GetVerifyRound()))
	case len(m.GetTaskId()) != 32 || len(m.GetModelId()) != 32 || len(m.GetOutputHash()) != 32 || len(m.GetInferReceiptHash()) != 32:
		return builderclient.Permanent(errors.New("panel OPEN_VERIFY: task_id, model_id, output_hash and infer_receipt_hash must be 32 bytes"))
	case m.GetProfileVersion() == 0 || m.GetWorkerOperatorAddress() == "":
		return builderclient.Permanent(errors.New("panel OPEN_VERIFY: profile_version and worker are required"))
	}
	if m.GetWorkerOperatorAddress() == p.cfg.Operator {
		return nil // the Worker of the task never sits on its own panel
	}
	taskID := hex.EncodeToString(m.GetTaskId())
	key := panelKey(taskID, m.GetVerifyRound())
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.pending[key]; ok {
		return nil
	}
	// A round answered before is looked at again: the chain may have opened a
	// new candidate window for it. Raise picks a new window and drops a repeat
	// of the one already answered.
	raisedWindow, reopened := p.done[key]
	if len(p.pending) >= maxPanelPending {
		// The oldest round goes, whose window is the likeliest to be over. A retryable error would
		// end the Builder's stream, and with it the orders this node works on.
		oldest := ""
		for k, o := range p.pending {
			if oldest == "" || o.arrived < p.pending[oldest].arrived {
				oldest = k
			}
		}
		delete(p.pending, oldest)
		p.log.Warn("panel round dropped: too many rounds are waiting for their window", "round", oldest)
	}
	p.arrived++
	p.pending[key] = &panelOpen{
		taskID: taskID, worker: m.GetWorkerOperatorAddress(), round: m.GetVerifyRound(),
		modelID: append([]byte(nil), m.GetModelId()...), profileVersion: m.GetProfileVersion(),
		outputHash: append([]byte(nil), m.GetOutputHash()...), inferReceiptHash: append([]byte(nil), m.GetInferReceiptHash()...),
		arrived: p.arrived, reopened: reopened, raisedWindow: raisedWindow,
	}
	return nil
}

// Run answers pending rounds until ctx ends.
func (p *PanelHandraiser) Run(ctx context.Context) error {
	t := time.NewTicker(p.cfg.Every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			p.Step(ctx)
		}
	}
}

// Step tries every pending round once.
func (p *PanelHandraiser) Step(ctx context.Context) {
	p.mu.Lock()
	keys := make([]string, 0, len(p.pending))
	for key := range p.pending {
		keys = append(keys, key)
	}
	p.mu.Unlock()
	sort.Strings(keys)
	for _, key := range keys {
		if ctx.Err() != nil {
			return
		}
		p.mu.Lock()
		open := p.pending[key]
		p.mu.Unlock()
		if open == nil {
			continue
		}
		finished, err := p.raise(ctx, open)
		p.mu.Lock()
		if !errors.Is(err, errNotReadyForDuty) {
			open.attempts++
		}
		if finished {
			delete(p.pending, key)
			window := open.sentWindow
			if window == "" {
				window = open.raisedWindow // nothing new raised: keep the one raised before
			}
			p.done[key] = window
			if len(p.done) > 4*maxPanelPending {
				p.done = map[string]string{key: window}
			}
		}
		p.mu.Unlock()
		switch {
		case err != nil && finished:
			p.log.Warn("panel handraise abandoned", "task_id", open.taskID, "panel_round", open.round, "error", err)
		case err != nil:
			p.log.Debug("panel handraise not sent yet", "task_id", open.taskID, "panel_round", open.round, "attempts", open.attempts, "error", err)
		}
	}
}

// raise sends the hand-raise of one round. finished is true when nothing more
// is to be tried for it: sent, the window closed, or this node is not in it.
func (p *PanelHandraiser) raise(ctx context.Context, open *panelOpen) (finished bool, err error) {
	if p.cfg.Ready != nil && !p.cfg.Ready() {
		return false, errNotReadyForDuty
	}
	member, err := p.cfg.Members.VerifierCandidateMember(ctx, open.taskID, open.round, p.cfg.Operator)
	switch {
	case errors.Is(err, chainclient.ErrVerifierWindowNotReady):
		return false, err
	case errors.Is(err, chainclient.ErrVerifierWindowClosed):
		if open.reopened {
			// Announced again: the next window may not be visible here yet.
			if open.attempts < reopenClosedAttempts {
				return false, err
			}
			return true, nil
		}
		p.log.Info("panel round closed before this node raised its hand", "task_id", open.taskID, "panel_round", open.round)
		return true, nil
	case errors.Is(err, chainclient.ErrNotVerifierCandidate):
		// Not in the window: no audit capability for the model, not effective
		// yet, excluded, or simply not among the candidates.
		p.log.Debug("this node is not a candidate of the panel round", "task_id", open.taskID, "panel_round", open.round)
		return true, nil
	case err != nil:
		// The window may not exist yet (the Builder can be ahead of this
		// node's view of the chain) or the node may be unreachable: retried,
		// but not for ever.
		if open.attempts >= maxPanelAttempts {
			p.log.Warn("panel round given up: its candidate window was never readable", "task_id", open.taskID, "panel_round", open.round, "error", err)
			return true, nil
		}
		return false, err
	}
	if member.OperatorAddress != p.cfg.Operator {
		return true, fmt.Errorf("candidate window answered for %s, not this node", member.OperatorAddress)
	}
	receipt := []byte(member.InferReceiptHash)
	if len(receipt) != 32 || !bytes.Equal(receipt, open.inferReceiptHash) {
		// The Builder's message disagrees with the chain: never sign it.
		p.log.Warn("panel OPEN_VERIFY names another infer receipt than the chain's window; no hand-raise", "task_id", open.taskID, "panel_round", open.round)
		return true, nil
	}
	window := panelWindowID(member)
	if open.reopened && window == open.raisedWindow {
		return true, nil // the window this node already raised its hand in
	}
	// A hand-raise is a promise to judge and commit in time: a round this
	// node cannot judge, or not before the commit deadline, gets none.
	if p.cfg.Fit != nil {
		fits, why, err := p.cfg.Fit.Fits(ctx, open.taskID, open.modelID, open.profileVersion)
		switch {
		case err != nil && open.attempts >= maxPanelAttempts:
			return true, fmt.Errorf("could not tell whether this node can judge the round: %w", err)
		case err != nil:
			return false, err
		case !fits:
			p.log.Info("no panel handraise: this node cannot judge the round in time", "task_id", open.taskID, "panel_round", open.round, "why", why)
			return true, nil
		}
	}
	if p.cfg.CapabilityGate != nil {
		evalHeight := member.ExpiryHeight
		if p.cfg.CurrentHeight != nil {
			if h := p.cfg.CurrentHeight(ctx); h > 0 {
				evalHeight = h
			}
		}
		modelHex := hex.EncodeToString(open.modelID)
		spec, ok := p.cfg.ProfileSpecs[config.MinPriceBidKey(modelHex, open.profileVersion)]
		if !ok {
			spec = handraise.ProfileSpec{ModelID: modelHex, ProfileVersion: open.profileVersion}
		}
		if gateErr := p.cfg.CapabilityGate.CanHandraiseOrAccept(evalHeight, spec); gateErr != nil {
			if errors.Is(gateErr, handraise.ErrAdmissionBrakeEngaged) {
				return false, nil
			}
			p.log.Info("no panel handraise: ADR-0047 capability gate refused profile", "task_id", open.taskID, "panel_round", open.round, "error", gateErr)
			return true, nil
		}
	}
	// Only now, with this node a candidate of an open window, does capacity
	// decide: a hand-raise is a promise to judge and commit in time.
	var candidateWorkUnits uint64
	if p.cfg.WorkUnits != nil {
		candidateWorkUnits = p.cfg.WorkUnits(ctx, open.taskID, open.modelID, open.profileVersion)
	}
	admitted, taken, openDuties, capacity := p.cfg.Capacity.TryReserveWorkUnits(open.taskID, open.round, candidateWorkUnits)
	if !admitted {
		if !open.heldBack {
			open.heldBack = true
			p.cfg.Capacity.NoteSkipped()
			p.log.Info("panel handraise held back: this node's open panel duties are at capacity; it is raised if a place frees before the window closes",
				"task_id", open.taskID, "panel_round", open.round, "open_duties", openDuties, "max_open_panel_duties", capacity,
				"expiry_height", member.ExpiryHeight)
		}
		return false, nil
	}
	// A hand-raise not sent gives back only a place this call took: a round
	// raised again in a new window may still hold the place of its earlier
	// hand-raise, and that one is not this call's to give back.
	sent := false
	defer func() {
		if !sent && taken {
			p.cfg.Capacity.Release(open.taskID, open.round)
		}
	}()
	snapshotID := []byte(member.CandidatePoolSnapshotID)
	taskID, _ := hex.DecodeString(open.taskID)
	nonce, err := p.cfg.Binding(ctx)
	if err != nil {
		return false, fmt.Errorf("current service binding: %w", err)
	}
	handraise := nodewire.VerifierHandraiseV1{
		SchemaVersion: nodewire.VerifierHandraiseSchemaVersionV1, ChainID: p.cfg.ChainID,
		TaskID: taskID, VerifyRound: open.round,
		InferReceiptHash: receipt, OutputHash: open.outputHash,
		ModelID: open.modelID, ProfileVersion: open.profileVersion,
		Member: nodewire.CandidateMemberRefV1{
			CandidatePoolSnapshotID: snapshotID, Slot: member.Slot, SlotVersion: member.SlotVersion, OperatorAddress: member.OperatorAddress,
		},
		Duty: nodewire.DutyVerifier, ServiceAuthorizationNonce: nonce, ExpiryHeight: member.ExpiryHeight,
	}
	digest, err := nodewire.VerifierHandraiseSigningDigest(handraise)
	if err != nil {
		return true, err
	}
	signature, err := p.cfg.Sign(ctx, digest)
	if err != nil {
		return false, fmt.Errorf("sign panel handraise: %w", err)
	}
	handraise.ServiceSignature = signature
	message, err := builderclient.VerifierHandraiseProto(handraise)
	if err != nil {
		return true, err
	}
	if err := p.cfg.Sender.SendVerifierHandraise(ctx, message); err != nil {
		if builderclient.IsPermanent(err) {
			return true, err
		}
		return false, err
	}
	sent = true
	open.sentWindow = window
	p.cfg.Capacity.Raised(open.taskID, open.round, member.ExpiryHeight, member.AssignmentDeadlineHeight)
	p.log.Info("panel handraise sent", "task_id", open.taskID, "panel_round", open.round, "slot", member.Slot, "expiry_height", member.ExpiryHeight,
		"new_window", open.reopened, "open_duties", openDuties, "max_open_panel_duties", capacity)
	return true, nil
}
