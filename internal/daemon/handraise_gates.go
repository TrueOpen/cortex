package daemon

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/modelservice"
)

// HandraiseChainView is the chain authority the standing handraise reads.
// *chainclient.KeeperABCIClient satisfies it. Every gate read is pinned to
// one committed height.
type HandraiseChainView interface {
	CommittedHeight(context.Context) (uint64, error)
	CortexNodeAt(ctx context.Context, operatorAddress string, height uint64) (chainclient.CortexNodeSnapshot, error)
	ServiceBondAt(ctx context.Context, operatorAddress string, height uint64) (chainclient.ServiceBondSnapshot, error)
	CurrentServiceKey(ctx context.Context, participantType, operatorAddress string, height uint64) (chainclient.ServiceKeySnapshot, error)
	CurrentCandidateMemberAt(ctx context.Context, operatorAddress string, height uint64) (chainclient.CandidateMemberRefSnapshot, error)
	ModelSupportScopeAt(ctx context.Context, operatorAddress, modelID, profileVersion string, height uint64) (chainclient.CommittedModelSupportScope, error)
	BuilderVrfKeyAt(ctx context.Context, operatorAddress string, height uint64) (chainclient.VrfKeySnapshot, error)
	// CommittedCurrentServiceKey serves the root path's Builder key reads.
	CommittedCurrentServiceKey(ctx context.Context, participantType, operatorAddress string) (chainclient.ServiceKeySnapshot, uint64, error)
}

// HandraiseLocal is the local state the gates read, every pass. FreeSlots is
// lease-backed (WithLeaseSlots); WorkloadReady is the Runtime's last
// readiness verdict. There are no drain controls yet, so Draining reports
// none (S9 Q10).
type HandraiseLocal interface {
	// WorkloadReady is Runtime.CheckWorkloadReadiness(ctx).Ready(): chain sync
	// lag, identity, signer and store (CD §5.1 H1).
	WorkloadReady(context.Context) bool
	// Draining reports a node-wide drain (CD §8.4) and the profiles being
	// drained out of supported_profiles (CD §7.3).
	Draining() (node bool, profiles map[HandraiseProfile]bool)
	// FreeSlots is capacity minus accepted, not yet terminal tasks; ok=false
	// means the runtime is not ready (CD §5.1 H3).
	FreeSlots(context.Context) (n uint32, ok bool)
}

// Profile verdicts.
const (
	profileExcluded   = iota // a fact (chain, drain or H4) leaves it out
	profileEligible          // H2 and H4 allow it
	profileReadFailed        // its support scope could not be read
)

type profileVerdict struct {
	HandraiseProfile
	class int
	why   string
	// cause is the error behind why, when there is one (logEligible reads
	// its typed facts).
	cause error
	// anchor: the Profile requires WORKER_ANCHOR_OPENING, so serving it takes
	// on an audit obligation (ADR-0040). Known only for an eligible Profile.
	anchor bool
}

// gateResult is one evaluation of the gates.
type gateResult struct {
	state     *handraiseState // offer(nil); nil: offer nothing
	why       string
	factual   bool   // the stop rests on chain/local facts, not on a failed read
	authNonce uint64 // current Cortex service_authorization_nonce, when authKnown
	authKnown bool

	open     bool           // no stop: offer() decides from the profiles
	base     handraiseState // member, nonce and free slots of an open result
	profiles []profileVerdict

	// drainProfiles is set when the stop is the node-wide drain or a node that is not ready: the Profiles
	// the chain facts still allow. The withdrawal keeps those of them the
	// last handraise offered, with no free slot (see drainWithdrawal).
	drainProfiles []HandraiseProfile
}

// drainWithdrawal is the standing handraise a draining node withdraws with:
// the Profiles of its last offer that are still eligible, and no free slot.
// A Builder refuses a handraise without Profiles as malformed and goes on
// offering against the last one until it expires, and every such offer is a
// NO_CAPACITY reject the Builder counts against the node. With its Profiles
// and free_slot_count 0 the handraise is taken, and the node leaves the
// Builder's rosters at the next root. It is not re-signed at the heartbeat;
// it is followed once by a copy that expires within drainLapse, so the
// Builder stops holding it, and counting the node as reachable, in a few
// blocks rather than a TTL later. ok is false when the drain is not the stop
// or no offered Profile is still eligible; the plain withdrawal is sent then.
func (r gateResult) drainWithdrawal(last handraiseState) (st handraiseState, ok bool) {
	if len(r.drainProfiles) == 0 {
		return handraiseState{}, false
	}
	st = handraiseState{Member: last.Member, AuthNonce: last.AuthNonce}
	for _, p := range last.Profiles {
		if slices.Contains(r.drainProfiles, p) {
			st.Profiles = append(st.Profiles, p)
		}
	}
	return st, len(st.Profiles) > 0
}

// offer is what may be offered to a Builder whose last live offer was prev
// (nil: none). A profile whose read failed stays in if prev offered it and is
// left out otherwise, so a failed read never changes an offer and never
// causes a send (only facts may close the offer, Q3).
func (r gateResult) offer(prev *handraiseState) (*handraiseState, bool, string) {
	if !r.open {
		return nil, r.factual, r.why
	}
	st := r.base
	st.Profiles = nil
	readFailed := false
	for _, v := range r.profiles {
		switch v.class {
		case profileEligible:
			st.Profiles = append(st.Profiles, v.HandraiseProfile)
		case profileReadFailed:
			readFailed = true
			if prev != nil && slices.Contains(prev.Profiles, v.HandraiseProfile) {
				st.Profiles = append(st.Profiles, v.HandraiseProfile)
			}
		}
	}
	if len(st.Profiles) == 0 {
		return nil, !readFailed, "H2/H4: no servable profile"
	}
	return &st, false, ""
}

type gateProfile struct {
	HandraiseProfile
	modelHex string
}

// chainFacts is the chain part of the gates at one committed height. It is
// reused for every pass at that height unless a read failed.
type chainFacts struct {
	height     uint64
	stop       string // a stop before drain is considered
	factual    bool
	authNonce  uint64
	authKnown  bool
	memberErr  string
	member     memberRef
	profiles   []profileVerdict // aligned with handraiseGates.profiles
	readFailed bool
	vrfOK      map[string]bool // Builders whose VRF key was read at height
}

type handraiseGates struct {
	operator string
	chain    HandraiseChainView
	local    HandraiseLocal
	profiles []gateProfile // ascending
	minBid   map[string]uint64
	log      *slog.Logger
	// anchor probes the local engine for ADR-0040 anchor commitments; nil
	// means it cannot serve them. Read only for a Profile requiring kind 5.
	anchor modelservice.AnchorCommitProber
	// admission is the anchor sidecar's admission signal (nil: no gate). Like
	// drain it is local and read every pass, and only when an otherwise
	// eligible Profile requires kind 5.
	admission *AnchorAdmission
	// diffusion serves image and video profiles (nil: every such Profile is
	// left out).
	diffusion *DiffusionWorker
	// capGate enforces ADR-0047 from_height, env_class_id, bf16 KV, and 90% AdmissionBrake.
	capGate      *handraise.NodeCapabilityGate
	profileSpecs map[string]handraise.ProfileSpec
	// auditMaterial is the V1 audit material plane switch: on, a Profile
	// whose material this node cannot build is left out (N3).
	auditMaterial bool

	// facts is the newest chain facts read without a failure. It is written by
	// the full pass (under the handraiser's evalMu) and read by the shrink
	// fast path as well, which never reads the chain.
	facts atomic.Pointer[chainFacts]
	// factsMaxAge is how many blocks old chain facts may be reused for a pass
	// that only holds or shrinks the offer (dispatch.handraise.
	// chain_facts_max_age_blocks); 0 or 1 re-reads at every new height.
	factsMaxAge uint64

	// Only the goroutine holding the handraiser's sendMu touches these.
	lastEligible string // the eligible set last logged
	// loggedEligible: the first evaluation was logged. loggedWhy is, per
	// Profile left out, the reason last logged and when.
	loggedEligible bool
	loggedWhy      map[HandraiseProfile]loggedReason
	now            func() time.Time // nil: time.Now
}

// leftOutReasonLogInterval is the least time between two logs of a changed
// reason for one Profile that stays left out.
const leftOutReasonLogInterval = time.Minute

type loggedReason struct {
	why string
	at  time.Time
}

func newHandraiseGates(operator string, chain HandraiseChainView, local HandraiseLocal, refs []config.ModelProfileRef, minBid map[string]uint64, log *slog.Logger) (*handraiseGates, error) {
	g := &handraiseGates{operator: operator, chain: chain, local: local, minBid: minBid, log: log}
	for _, r := range refs {
		raw, err := hex.DecodeString(r.ModelID)
		if err != nil || len(raw) != 32 {
			return nil, fmt.Errorf("standing handraise: model_id %q is not 32-byte hex", r.ModelID)
		}
		p := gateProfile{modelHex: r.ModelID}
		copy(p.ModelID[:], raw)
		p.Version = r.ProfileVersion
		g.profiles = append(g.profiles, p)
	}
	slices.SortFunc(g.profiles, func(a, b gateProfile) int { return a.compare(b.HandraiseProfile) })
	return g, nil
}

// evaluate runs CD §5.1 H1–H4 plus the service-key-rotation and drain stops
// at the committed height. intervalKnown says whether an expiry_height can be
// computed yet. Chain facts come from the per-height memo; the local inputs
// are read every pass.
func (g *handraiseGates) evaluate(ctx context.Context, height uint64, intervalKnown bool) gateResult {
	return g.evaluateWith(ctx, g.chainFacts(ctx, height), height, intervalKnown)
}

// evaluateWith is evaluate on chain facts already read: it reads only local
// inputs (drain, the capability gate, free slots, the anchor admission
// signal). height is the pass's committed height (the capability gate's
// from_height); f may be from an earlier one.
//
// A node that is not ready refuses every offer, whatever the reason, so its
// handraise is withdrawn as for a drain, also when a chain read failed.
func (g *handraiseGates) evaluateWith(ctx context.Context, f *chainFacts, height uint64, intervalKnown bool) gateResult {
	res := gateResult{authNonce: f.authNonce, authKnown: f.authKnown}
	ready := g.local.WorkloadReady(ctx)
	if f.stop != "" {
		res.why, res.factual = f.stop, f.factual || !ready
		return res
	}
	drainNode, drainProfiles := g.local.Draining()
	if drainNode || !ready {
		res.why, res.factual = "draining", true
		if !ready {
			res.why = "H1: workload not ready"
		}
		if f.memberErr == "" {
			for _, v := range f.profiles {
				if v.class == profileEligible {
					res.drainProfiles = append(res.drainProfiles, v.HandraiseProfile)
				}
			}
		}
		return res
	}
	if f.memberErr != "" {
		res.why = "H1: " + f.memberErr
		return res
	}
	if !intervalKnown {
		res.why = "block interval not observed yet"
		return res
	}
	res.profiles = make([]profileVerdict, len(f.profiles))
	copy(res.profiles, f.profiles)
	for i := range res.profiles {
		if drainProfiles[res.profiles[i].HandraiseProfile] {
			res.profiles[i].class, res.profiles[i].why, res.profiles[i].cause = profileExcluded, "draining", nil
			continue
		}
		if g.capGate != nil && res.profiles[i].class == profileEligible {
			modelHex := hex.EncodeToString(res.profiles[i].ModelID[:])
			spec, ok := g.profileSpecs[config.MinPriceBidKey(modelHex, res.profiles[i].Version)]
			if !ok {
				spec = handraise.ProfileSpec{ModelID: modelHex, ProfileVersion: res.profiles[i].Version}
			}
			// The Worker form: a profile whose tokenizer is still on its first
			// load is left out of the offer until the load ends.
			if err := g.capGate.CanWorkerHandraiseOrAccept(height, spec); err != nil {
				res.profiles[i].class, res.profiles[i].why = profileExcluded, "ADR-0047 gate: "+err.Error()
			}
		}
	}
	// Logged before the admission gate is applied: the gate opens and closes
	// with the sidecar's backlog and logs that itself (rate limited), so its
	// flips do not make every Profile left out for a standing reason be
	// logged again.
	g.logEligible(res.profiles)
	free, ok := g.local.FreeSlots(ctx)
	if !ok {
		free = 0 // H3
	}
	g.applyAnchorAdmission(res.profiles, &free)
	res.open = true
	res.base = handraiseState{Member: f.member, AuthNonce: f.authNonce, FreeSlots: free}
	res.state, res.factual, res.why = res.offer(nil)
	return res
}

// chainFacts returns the memo for height, reading it first if needed.
func (g *handraiseGates) chainFacts(ctx context.Context, height uint64) *chainFacts {
	if f := g.facts.Load(); f != nil && f.height == height {
		return f
	}
	return g.readFacts(ctx, height)
}

// reusableFacts returns the memo when it is at most factsMaxAge blocks behind
// height (and not ahead of it), so a pass that holds or shrinks the offer
// needs no chain read; otherwise it reads the chain at height. fresh reports
// facts read at height.
func (g *handraiseGates) reusableFacts(ctx context.Context, height uint64) (f *chainFacts, fresh bool) {
	if f := g.facts.Load(); f != nil && f.height <= height && height-f.height < max(g.factsMaxAge, 1) {
		return f, f.height == height
	}
	f = g.chainFacts(ctx, height)
	return f, f.height == height
}

// lastFacts is the newest chain facts read without a failure (nil: none
// yet). The shrink fast path offers from them without reading the chain.
func (g *handraiseGates) lastFacts() *chainFacts { return g.facts.Load() }

// readFacts reads the chain part of the gates at height and keeps it as the
// memo unless a read failed.
func (g *handraiseGates) readFacts(ctx context.Context, height uint64) *chainFacts {
	f := &chainFacts{height: height, vrfOK: map[string]bool{}}
	// The key is read even when an earlier fact stops the offer, so a
	// withdrawal carries the current nonce.
	key, keyErr := g.chain.CurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, g.operator, height)
	if keyErr == nil {
		f.authNonce, f.authKnown = key.AuthorizationNonce.Uint64(), true
	}
	bond, stop, factual, readErr := g.identityStop(ctx, height, key, keyErr)
	f.stop, f.factual, f.readFailed = stop, factual, readErr
	if f.stop == "" {
		member, err := g.chain.CurrentCandidateMemberAt(ctx, g.operator, height)
		if err == nil {
			f.member, err = memberRefFrom(member, g.operator)
		} else {
			f.readFailed = true
		}
		if err != nil {
			f.memberErr = "candidate member: " + err.Error()
		}
		f.profiles = g.readProfiles(ctx, height, bond, f)
	}
	if !f.readFailed {
		g.facts.Store(f)
	}
	return f
}

// identityStop is H1 on the node, bond and key, and the rotation stop.
// readErr reports a stop caused by a failed read.
func (g *handraiseGates) identityStop(ctx context.Context, height uint64, key chainclient.ServiceKeySnapshot, keyErr error) (bond chainclient.ServiceBondSnapshot, stop string, factual, readErr bool) {
	node, err := g.chain.CortexNodeAt(ctx, g.operator, height)
	if err != nil {
		return bond, "H1: read Cortex node: " + err.Error(), false, true
	}
	if node.OperatorAddress != g.operator || (!strings.EqualFold(node.Status, "REGISTERED") && !strings.EqualFold(node.Status, "ACTIVE")) {
		return bond, "H1: Cortex node status " + node.Status, true, keyErr != nil
	}
	bond, err = g.chain.ServiceBondAt(ctx, g.operator, height)
	if err != nil {
		return bond, "H1: read service bond: " + err.Error(), false, true
	}
	if bond.OperatorAddress != g.operator || !bond.CandidateEligible() {
		return bond, "H1: service bond status " + bond.Status, true, keyErr != nil
	}
	if keyErr != nil {
		return bond, "H1: read service key: " + keyErr.Error(), false, true
	}
	if key.Status != "ACTIVE" {
		// Not a fact to withdraw on: a withdrawal signed by a revoked key
		// authorizes nothing, so the last handraise just expires by height.
		return bond, "H1: service key " + key.Status, false, false
	}
	if key.HasPendingRotation {
		return bond, "service key rotation pending (CD §8.4)", true, false
	}
	return bond, "", false, false
}

// readProfiles reads H2 for every profile H4 allows, at height.
func (g *handraiseGates) readProfiles(ctx context.Context, height uint64, bond chainclient.ServiceBondSnapshot, f *chainFacts) []profileVerdict {
	out := make([]profileVerdict, len(g.profiles))
	for i, p := range g.profiles {
		out[i].HandraiseProfile = p.HandraiseProfile
		if g.minBid[config.MinPriceBidKey(p.modelHex, p.Version)] == 0 {
			out[i].why = "no min_price_bid (H4)"
			continue
		}
		anchor, err := g.support(ctx, height, bond, p)
		var read errScopeRead
		switch {
		case err == nil:
			out[i].class, out[i].anchor = profileEligible, anchor
		case errors.As(err, &read), errors.Is(err, modelservice.ErrAnchorCommitProbeFailed):
			out[i].class, out[i].why, out[i].cause = profileReadFailed, err.Error(), err
			f.readFailed = true
		default:
			out[i].why, out[i].cause = "H2: "+err.Error(), err
		}
	}
	return out
}

// applyAnchorAdmission applies the anchor sidecar's admission signal to one
// evaluation: vs are the Profile verdicts and free the slots about to be
// advertised. The signal is local and read every pass, and not at all when no
// eligible Profile requires WORKER_ANCHOR_OPENING.
//
//   - The signal says no (or is missing or stale): every such Profile is left
//     out. It is a fact, not a failed read, so a Profile offered before is not
//     kept, and a node with nothing else to offer withdraws.
//   - A slot signal on a node whose eligible Profiles all require kind 5: the
//     Profiles stay and free becomes min(free, free audit slots). A Builder
//     sends no offer to a handraise with no free slot, and counts a reject
//     against the node only while the handraise advertises one, so zero is
//     advertised as zero. This is ordinary capacity: a lower count is signed
//     at once and a higher one waits for the minimum change interval
//     (decideHandraise), so the count is never re-signed faster than that
//     interval however the slots move, and nothing is withdrawn or reopened.
//   - A slot signal on a node that also offers other Profiles: the one
//     free_slot_count cannot say "none for these Profiles", so they are left
//     out while no audit slot is free and offered while one is.
func (g *handraiseGates) applyAnchorAdmission(vs []profileVerdict, free *uint32) {
	if g.admission == nil {
		return
	}
	gated, others := 0, 0
	for _, v := range vs {
		switch {
		case v.class != profileEligible:
		case v.anchor:
			gated++
		default:
			others++
		}
	}
	if gated == 0 {
		return
	}
	slots, limited, refusal := g.admission.Capacity()
	why := ""
	switch {
	case refusal != nil:
		why = "anchor admission: " + refusal.Error()
	case !limited:
		return
	case others == 0:
		*free = min(*free, uint32(slots))
		return
	case slots == 0:
		why = "anchor admission: no free audit slot"
	default:
		return
	}
	for i := range vs {
		if vs[i].class == profileEligible && vs[i].anchor {
			vs[i].class, vs[i].why = profileExcluded, why
		}
	}
}

// logEligible logs the profiles left out and why:
//
//   - at the first evaluation after start, every one of them, as a warning.
//     A node whose only model is left out from the start has an eligible set
//     that never changes (empty, and empty again), so the rule below alone
//     said nothing at all, and an operator could not tell why the model was
//     never listed (testnet: a local env_class_id that differs from the one
//     declared on chain);
//   - when the eligible set changes, every one of them;
//   - when the reason of a Profile that stays left out changes, that Profile,
//     as a warning, at most once per leftOutReasonLogInterval: the reason at
//     the first evaluation is often a start-up one (the engine not ready
//     yet), and the lasting one shows only later.
//
// A reason that is an environment class mismatch names both values.
func (g *handraiseGates) logEligible(vs []profileVerdict) {
	var eligible []string
	for _, v := range vs {
		if v.class == profileEligible {
			eligible = append(eligible, hex.EncodeToString(v.ModelID[:])+"@"+strconv.FormatUint(uint64(v.Version), 10))
		}
	}
	key := strings.Join(eligible, ",")
	first := !g.loggedEligible
	changed := key != g.lastEligible
	g.loggedEligible, g.lastEligible = true, key
	now := time.Now
	if g.now != nil {
		now = g.now
	}
	if g.loggedWhy == nil {
		g.loggedWhy = map[HandraiseProfile]loggedReason{}
	}
	for _, v := range vs {
		if v.class == profileEligible {
			delete(g.loggedWhy, v.HandraiseProfile)
			continue
		}
		last, seen := g.loggedWhy[v.HandraiseProfile]
		reasonChanged := seen && last.why != v.why && now().Sub(last.at) >= leftOutReasonLogInterval
		if !first && !changed && !reasonChanged {
			continue
		}
		g.loggedWhy[v.HandraiseProfile] = loggedReason{why: v.why, at: now()}
		args := []any{"model_id", hex.EncodeToString(v.ModelID[:]), "profile_version", v.Version, "why", v.why}
		var envClass *chainclient.EnvClassMismatchError
		if errors.As(v.cause, &envClass) {
			chainValue := envClass.OnChain
			if !envClass.Declared {
				chainValue = "(none declared)"
			}
			args = append(args, "local_env_class_id", envClass.Local, "chain_env_class_id", chainValue,
				"fix", "declare the local env_class_id on chain for this operator, or register this node with the class the chain holds")
		}
		switch {
		case first:
			g.log.Warn("profile left out of standing handraise at startup: it is not offered to any Builder", args...)
		case reasonChanged && !changed:
			g.log.Warn("profile still left out of standing handraise, for a new reason", args...)
		default:
			g.log.Info("profile left out of standing handraise", args...)
		}
	}
}

// builder is the per-Builder part of H1: without a readable VRF key none of
// that Builder's tickets could be checked. A success is memoised by height.
func (g *handraiseGates) builder(ctx context.Context, height uint64, builder string) error {
	return g.builderAt(ctx, g.facts.Load(), height, builder)
}

// builderAt is builder against the chain facts f a pass decides on: a VRF key
// already read with them is not read again. The map is touched only by the
// full pass (under the handraiser's evalMu).
func (g *handraiseGates) builderAt(ctx context.Context, f *chainFacts, height uint64, builder string) error {
	if f != nil && f.vrfOK[builder] && (f.height == height || f == g.facts.Load()) {
		return nil
	}
	at := height
	if f != nil {
		at = f.height
	}
	if _, err := g.chain.BuilderVrfKeyAt(ctx, builder, at); err != nil {
		return fmt.Errorf("H1: Builder %s VRF key: %w", builder, err)
	}
	if f != nil && f == g.facts.Load() {
		f.vrfOK[builder] = true
	}
	return nil
}

// errScopeRead marks a support scope that could not be read.
type errScopeRead struct{ err error }

func (e errScopeRead) Error() string { return "read support scope: " + e.err.Error() }
func (e errScopeRead) Unwrap() error { return e.err }

// support is H2 for one profile on the committed facts the dispatch pool is
// built from (KC §4.4), with the same rules as the Verifier eligibility in
// handraise_eligibility.go. anchor reports whether the Profile requires
// WORKER_ANCHOR_OPENING.
func (g *handraiseGates) support(ctx context.Context, height uint64, bond chainclient.ServiceBondSnapshot, p gateProfile) (anchor bool, err error) {
	scope, err := g.chain.ModelSupportScopeAt(ctx, g.operator, p.modelHex, strconv.FormatUint(uint64(p.Version), 10), height)
	if errors.Is(err, chainclient.ErrNotFound) {
		return false, err
	}
	if err != nil {
		return false, errScopeRead{err}
	}
	if err := scopeSupportProblem(scope, bond, g.operator, p.modelHex, p.Version); err != nil {
		return false, err
	}
	// Not a failed read: an engine without the anchor sidecar is a local fact,
	// so the Profile is left out (and logged by logEligible) rather than kept.
	// A probe the engine did not answer (ErrAnchorCommitProbeFailed) is a
	// failed read, and readProfiles keeps the Profile as it was offered.
	// A diffusion Profile is served by the step checker: it is left out
	// unless this node is configured for its registry entry.
	if err := diffusionCapabilityProblem(g.diffusion, scope.Profile); err != nil {
		return false, err
	}
	if g.auditMaterial {
		if err := auditMaterialPackagingProblem(g.diffusion, scope.Profile); err != nil {
			return false, err
		}
	}
	return profileRequiresAnchorOpening(scope.Profile), anchorCapabilityProblem(ctx, g.anchor, scope.Profile)
}

// scopeSupportProblem is H2 (and CD §5.1 check 4) on an already read scope:
// nil when the profile is registered, bonded, capable, declared and fresh for
// operator. The standing handraise and the Dispatcher share it.
func scopeSupportProblem(scope chainclient.CommittedModelSupportScope, bond chainclient.ServiceBondSnapshot, operator, modelHex string, version uint32) error {
	prof := scope.Profile
	if prof.Profile.ModelID != modelHex || prof.Profile.ProfileVersion.Uint32() != version {
		return fmt.Errorf("Keeper profile identity does not match")
	}
	modelStatus, profileStatus := strings.ToUpper(prof.Model.Status), strings.ToUpper(prof.Profile.Status)
	if (modelStatus != "REGISTERED" && modelStatus != "ACTIVE") || (profileStatus != "REGISTERED" && profileStatus != "ACTIVE") {
		return fmt.Errorf("model %s / profile %s is not accepting work", modelStatus, profileStatus)
	}
	// The bond in force this epoch, as the chain counts it: a top-up made in
	// the current epoch does not count yet.
	if floor, effective := prof.Profile.MinStake.Uint64(), bond.EffectiveBond(scope.Height, scope.EpochLengthBlocks); floor == 0 || effective < floor {
		return fmt.Errorf("bond in force %d (active %d) is below min_stake %d", effective, bond.ActiveBond.Uint64(), floor)
	}
	if err := scope.Capability.Validate(); err != nil {
		return err
	}
	if scope.Capability.OperatorAddress != operator || scope.Capability.ModelID != modelHex || !scope.Capability.InferenceCapability {
		return fmt.Errorf("no inference capability")
	}
	if err := scope.Support.Validate(); err != nil {
		return err
	}
	if scope.Support.OperatorAddress != operator || scope.Support.ModelID != modelHex || !scope.Support.DeclaredSupport {
		return fmt.Errorf("support is not declared")
	}
	if scope.EpochLengthBlocks == 0 {
		return fmt.Errorf("epoch length unknown")
	}
	if fresh := scope.Support.SupportFreshUntilEpoch.Uint64(); fresh == 0 || scope.Height/scope.EpochLengthBlocks >= fresh {
		return fmt.Errorf("support is stale")
	}
	if !scope.Support.SupportActive && profileStatus != "REGISTERED" {
		return fmt.Errorf("support is not active for an ACTIVE profile")
	}
	return nil
}

func memberRefFrom(m chainclient.CandidateMemberRefSnapshot, operator string) (memberRef, error) {
	if len(m.CandidatePoolSnapshotID) != 32 || m.SlotVersion == 0 || m.OperatorAddress != operator {
		return memberRef{}, fmt.Errorf("candidate member reference is incomplete or names another operator")
	}
	r := memberRef{Slot: m.Slot, SlotVersion: m.SlotVersion, Operator: m.OperatorAddress}
	copy(r.SnapshotID[:], m.CandidatePoolSnapshotID)
	return r, nil
}
