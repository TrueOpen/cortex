package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/identity"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/store/layout"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

const (
	reasonNoCapacity = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_NO_CAPACITY
	reasonProfile    = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_PROFILE_UNAVAILABLE
	reasonExpired    = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_EXPIRED
	reasonInvalid    = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_INVALID_TICKET
	reasonLiability  = taskv1.DispatchRejectReasonV1_DISPATCH_REJECT_REASON_V1_LIABILITY_EXHAUSTED
)

// Local reject classes (CD §5.1 "可审计的 reason 类别"; Q2).
const (
	classRotationPending = "service_key_rotation_pending"
	// classBuilderRotationPending: the Builder's own pending rotation
	// activates at or before the order (wire PHASE1_CONTRACT).
	classBuilderRotationPending = "builder_service_key_rotation_pending"
	classOrderInvalid           = "order_invalid"
	classOrderExpired           = "order_expired"
	classStaleBoundChange       = "builder_stale_bound_change_height"
	classNodeIneligible         = "node_ineligible"
	classWinnerIneligible       = "winner_ineligible"
	classProfileUnavailable     = "profile_unavailable"
	classPriceBelowMin          = "price_below_min"
	classInputMismatch          = "input_metadata_mismatch"
	classInputTooLarge          = "input_too_large"
	classOutputBudgetTooLarge   = "output_budget_too_large"
	classAnchorSequenceTooLong  = "anchor_sequence_too_long"
	// classAnchorSequenceLimitUnknown: no bound on the sequence an audit can
	// be opened for is known to this node.
	classAnchorSequenceLimitUnknown = "anchor_sequence_limit_unknown"
	classNoFreeSlot                 = "no_free_slot"
	classMaterialRoom               = "audit_material_room"
	// classBondBelowOrderMultiple: this node's bond is below
	// worker_bond_order_value_multiple times the order's value; the chain
	// would refuse the record, and it confirms a LIABILITY_EXHAUSTED reject.
	classBondBelowOrderMultiple = "bond_below_order_value_multiple"
	classBuilderRetiring        = "builder_retiring"
	// classAnchorAdmission: the anchor sidecar admits no new audit obligation
	// right now (ADR-0040); a moment, like no_free_slot.
	classAnchorAdmission = "anchor_admission"
	// classChainPaused: the chain has paused dispatch to this Worker; the
	// Builder should not have offered, so this answers an offer routed before
	// it saw the pause.
	classChainPaused = ChainPausedReason
	// classAuditOnly: this node serves anchor audits only and runs no model.
	classAuditOnly = "audit_only"
	// classDiffusionNoRequest: an image or video order whose W names no open
	// spec of the profile's registry entry for its task type.
	classDiffusionNoRequest = "diffusion_no_request"
	// classInlineInputMismatch: DispatchOfferV1 carries non-empty inline_input
	// whose size or SHA-256 digest does not match the ticket and signed order.
	classInlineInputMismatch = "inline_input_hash_mismatch"
)

// AuditOnlyReason is why an audit-only node offers nothing and takes no order.
const AuditOnlyReason = "audit_only: this node serves anchor audits only (verifier.audit.only) and runs no model service"

// verdict is one signed-reject decision.
type verdict struct {
	reason      taskv1.DispatchRejectReasonV1
	class       string
	builderSide bool // CD §5.1 2a: the Builder's stale ticket, not this node's reject
	detail      string
}

func refuse(reason taskv1.DispatchRejectReasonV1, class, format string, args ...any) *verdict {
	return &verdict{reason: reason, class: class, detail: fmt.Sprintf(format, args...)}
}

// prechecks runs CD §5.1 checks 2, 2a, 3, 4, 6 and 7 in that order, every
// chain read pinned to height. oraw is the order carrier as received and
// session its Session read at height (nil: not on chain). Check 5 is the
// lease. A nil verdict and nil error means accept; an error is a failed read
// (retryable). anchor reports that the Profile requires
// WORKER_ANCHOR_OPENING, so accepting takes on an audit obligation.
func (d *Dispatcher) prechecks(ctx context.Context, t *taskv1.DispatchTicketV1, so *taskv1.SignedOrderV2, oraw []byte, session *chainclient.SessionSnapshot, height uint64) (v *verdict, anchor bool, diffusion string, err error) {
	v, anchor, diffusion, err = d.prechecksAt(ctx, t, so, oraw, session, height)
	if v != nil || err != nil {
		diffusion = ""
	}
	return v, anchor, diffusion, err
}

// prechecksAt is prechecks; diffusion is the registration_hash of an image,
// video or speech order's profile, whose input is checked before the accept.
func (d *Dispatcher) prechecksAt(ctx context.Context, t *taskv1.DispatchTicketV1, so *taskv1.SignedOrderV2, oraw []byte, session *chainclient.SessionSnapshot, height uint64) (v *verdict, anchor bool, diffusion string, err error) {
	if v, err := d.checkOrder(ctx, t, so, oraw, session, height); v != nil || err != nil {
		return v, false, "", err
	}
	o := so.GetOrder()
	modelHex := hex.EncodeToString(o.GetModelId())
	version := o.GetProfileVersion()
	scope, err := d.chain.ModelSupportScopeAt(ctx, d.cfg.Operator, modelHex, strconv.FormatUint(uint64(version), 10), height)
	haveScope := err == nil
	if err != nil && !errors.Is(err, chainclient.ErrNotFound) {
		return nil, false, "", builderclient.Retryable(fmt.Errorf("support scope: %w", err))
	}
	var need big.Int
	var available uint64
	bond, v, err := d.checkNode(ctx, o, scope, haveScope, height, &need, &available)
	if v != nil || err != nil {
		return v, false, "", err
	}
	defer func() {
		// D9: an offer that passed every check reserves its liability, in one step with the check
		// that it still fits next to what this node reserved for its other offers and its accepted,
		// unrecorded tickets (acceptedLiabilities). It counts from here until its record is in the
		// chain state, or goes back with a reject or a drop.
		if v != nil || err != nil || need.Sign() <= 0 {
			return
		}
		digest, derr := dispatchwire.Digest(t)
		if derr != nil {
			return
		}
		if pending, ok := d.liab.reserve(layout.StoredHash(digest), &need, available, height, d.cfg.Now()); !ok {
			v = refuse(reasonNoCapacity, classWinnerIneligible, "available bond %d less %s reserved for offers and accepted orders not yet recorded is below required_task_liability %s",
				available, pending, &need)
			anchor, diffusion = false, ""
		}
	}()
	taskID, _ := hash32(t.GetTaskId())
	if v, err := d.checkProfile(ctx, modelHex, version, scope, haveScope, bond, taskID); v != nil || err != nil {
		return v, false, "", err
	}
	if scope.Profile.Profile.IsDiffusion() {
		if v := d.diffusionOrder(o, scope.Profile); v != nil {
			return v, false, "", nil
		}
		diffusion = scope.Profile.Profile.DiffusionRegistrationHash()
	}
	anchor = profileRequiresAnchorOpening(scope.Profile)
	if anchor {
		if v := d.anchorSequenceLimit(o); v != nil {
			return v, anchor, "", nil
		}
	}
	if v := d.checkPrice(o, modelHex, version); v != nil {
		return v, anchor, "", nil
	}
	return d.checkInput(t, o), anchor, diffusion, nil
}

// checkOrder is check 2 (order structure, user signature, task identity,
// session owner and status, expiry, BuilderSet) and 2a (bound_change_height).
// The carrier is decoded once.
func (d *Dispatcher) checkOrder(ctx context.Context, t *taskv1.DispatchTicketV1, so *taskv1.SignedOrderV2, oraw []byte, session *chainclient.SessionSnapshot, height uint64) (*verdict, error) {
	// No EVM chain id is configured at this layer, so a carrier that states
	// no signature_chain_id (signed before the field existed) has no known
	// EIP-712 domain. Such legacy carriers are out of scope for Phase 1
	// dispatch and are refused by name (M3).
	view, err := nodewire.ParseSignedOrder(hex.EncodeToString(oraw), 0, d.cfg.FeeDenom)
	if errors.Is(err, nodewire.ErrNoSignatureChainID) {
		return refuse(reasonInvalid, classOrderInvalid, "legacy order carrier without signature_chain_id is not accepted for Phase 1 dispatch"), nil
	}
	if err != nil {
		return refuse(reasonInvalid, classOrderInvalid, "order: %v", err), nil
	}
	facts, o := view.Facts, so.GetOrder()
	taskID := identity.TaskID(facts.SessionID, facts.OrderSequence)
	switch {
	case facts.ChainID != d.cfg.ChainID:
		return refuse(reasonInvalid, classOrderInvalid, "order chain_id %q", facts.ChainID), nil
	case !bytes.Equal(view.TaskHash[:], t.GetTaskHash()):
		return refuse(reasonInvalid, classOrderInvalid, "order hashes to %x, the ticket binds task_hash %x", view.TaskHash, t.GetTaskHash()), nil
	case taskID == (codec.Hash{}) || !bytes.Equal(taskID[:], t.GetTaskId()):
		return refuse(reasonInvalid, classOrderInvalid, "order derives task_id %x, the ticket binds %x", taskID, t.GetTaskId()), nil
	case len(o.GetSessionId()) != 32 || !bytes.Equal(o.GetSessionId(), t.GetSessionId()) || o.GetOrderSequence() != t.GetOrderSequence():
		return refuse(reasonInvalid, classOrderInvalid, "order session/sequence differ from the ticket"), nil
	}
	if o.GetOrderExpireHeight() <= height {
		return refuse(reasonExpired, classOrderExpired, "order_expire_height %d <= committed height %d", o.GetOrderExpireHeight(), height), nil
	}
	user, err := nodewire.CanonicalOperatorAddressBytes("user_address", o.GetUserAddress())
	if err != nil {
		return refuse(reasonInvalid, classOrderInvalid, "%v", err), nil
	}
	if session == nil {
		return refuse(reasonInvalid, classOrderInvalid, "the session is not on chain"), nil
	}
	// wire b30fba8: admission bounds order_expire_height - earliest_submit_height
	// by the Session's frozen max_order_lifetime_blocks.
	if err := dispatch.ValidateOrderLifetime(o.GetEarliestSubmitHeight(), o.GetOrderExpireHeight(), session.Dispatch.MaxOrderLifetimeBlocks); err != nil {
		return refuse(reasonInvalid, classOrderInvalid, "%v (max_order_lifetime_blocks %d)", err, session.Dispatch.MaxOrderLifetimeBlocks), nil
	}
	if session.Status != "ACTIVE" && session.Status != "IDLE" {
		return refuse(reasonInvalid, classOrderInvalid, "the session is %s", session.Status), nil
	}
	// Compared as canonical account bytes, like the signer (M-b).
	if owner, err := nodewire.CanonicalOperatorAddressBytes("session owner", session.OwnerUserAddress); err != nil || !bytes.Equal(owner, user) {
		return refuse(reasonInvalid, classOrderInvalid, "order user %s is not the session owner %s", o.GetUserAddress(), session.OwnerUserAddress), nil
	}
	if !bytes.Equal(view.Signer, user) {
		delegated := len(session.SessionKey) == 20 && bytes.Equal(view.Signer, session.SessionKey) &&
			o.GetSessionAnchorHeight() >= session.SessionKeySetHeight && height <= session.SessionKeyExpiryHeight
		if !delegated {
			return refuse(reasonInvalid, classOrderInvalid, "the order is signed by neither user_address nor a live session key"), nil
		}
	}
	set, err := d.chain.BuilderSetAt(ctx, height)
	if err != nil {
		return nil, builderclient.Retryable(fmt.Errorf("BuilderSet: %w", err))
	}
	if set.BuilderSetID != o.GetBuilderSetId() || !bytes.Equal(set.SetHash[:], o.GetBuilderSetHash()) || !slices.Contains(set.Builders, t.GetBuilderAddress()) {
		return refuse(reasonInvalid, classOrderInvalid, "order BuilderSet %s is not the current set %s with the Builder in it", o.GetBuilderSetId(), set.BuilderSetID), nil
	}
	// Check 2a: Keeper refuses such an entry as the Builder's preflight error,
	// so this reject does not count toward this node's reject rate.
	if session.BoundChangeHeight != t.GetBoundChangeHeight() {
		v := refuse(reasonInvalid, classStaleBoundChange, "ticket bound_change_height %d, chain %d", t.GetBoundChangeHeight(), session.BoundChangeHeight)
		v.builderSide = true
		return v, nil
	}
	return nil, nil
}

// checkNode is check 3: H1 at accept time plus KC §10.1.1 step 7 winner
// eligibility, so a ticket this node could not win is refused, not accepted.
func (d *Dispatcher) checkNode(ctx context.Context, o *taskv1.TaskOrderV3, scope chainclient.CommittedModelSupportScope, haveScope bool, height uint64, needOut *big.Int, availableOut *uint64) (chainclient.ServiceBondSnapshot, *verdict, error) {
	var bond chainclient.ServiceBondSnapshot
	if !d.cfg.Local.WorkloadReady(ctx) {
		return bond, refuse(reasonNoCapacity, classNodeIneligible, "workload not ready"), nil
	}
	node, err := d.chain.CortexNodeAt(ctx, d.cfg.Operator, height)
	if errors.Is(err, chainclient.ErrNotFound) {
		return bond, refuse(reasonNoCapacity, classNodeIneligible, "this node is not registered on chain"), nil
	}
	if err != nil {
		return bond, nil, builderclient.Retryable(fmt.Errorf("Cortex node: %w", err))
	}
	if node.OperatorAddress != d.cfg.Operator || (!strings.EqualFold(node.Status, "REGISTERED") && !strings.EqualFold(node.Status, "ACTIVE")) {
		return bond, refuse(reasonNoCapacity, classNodeIneligible, "Cortex node status %s", node.Status), nil
	}
	if drain, _ := d.cfg.Local.Draining(); drain {
		return bond, refuse(reasonNoCapacity, classNodeIneligible, "draining"), nil
	}
	bond, err = d.chain.ServiceBondAt(ctx, d.cfg.Operator, height)
	if errors.Is(err, chainclient.ErrNotFound) {
		return bond, refuse(reasonNoCapacity, classNodeIneligible, "this node has no service bond on chain"), nil
	}
	if err != nil {
		return bond, nil, builderclient.Retryable(fmt.Errorf("service bond: %w", err))
	}
	if bond.OperatorAddress != d.cfg.Operator || !bond.CandidateEligible() {
		return bond, refuse(reasonNoCapacity, classWinnerIneligible, "service bond status %s", bond.Status), nil
	}
	if !haveScope {
		return bond, nil, nil // check 4 refuses the profile
	}
	// The chain judges the winner's bond at the record by the bond in force
	// in that epoch (EffectiveActiveBond), not active_bond: a top-up counts
	// only from the next epoch. Measured at height, before the record, that
	// figure can only be lower than the chain's, barring a slash in between.
	// The slash leg of the task liability is taken from active_bond, the
	// larger figure, so the liability the chain asks once the top-up is in
	// force is covered too.
	active := bond.ActiveBond.Uint64()
	effective := bond.EffectiveBond(height, scope.EpochLengthBlocks)
	available := bond.AvailableBond(height, scope.EpochLengthBlocks)
	if stake := scope.Profile.Profile.MinStake.Uint64(); available < stake {
		return bond, refuse(reasonNoCapacity, classWinnerIneligible, "available bond %d is below min_stake %d", available, stake), nil
	}
	lp, err := d.chain.WorkerLiabilityParamsAt(ctx, height)
	if err != nil {
		return bond, nil, builderclient.Retryable(fmt.Errorf("liability params: %w", err))
	}
	need, err := requiredTaskLiability(o.GetGenerationParams().GetMaxOutputTokens(), o.GetPriceBid().GetAtomicUnits(),
		scope.Profile.Profile.PricingProfile.VerifyRatioBPS, active, lp)
	if err != nil {
		return bond, refuse(reasonInvalid, classOrderInvalid, "task liability: %v", err), nil
	}
	if need.Cmp(new(big.Int).SetUint64(available)) > 0 {
		return bond, refuse(reasonNoCapacity, classWinnerIneligible, "available bond %d is below required_task_liability %s", available, need), nil
	}
	// What this node reserved for its other offers and accepted, unrecorded orders is checked
	// with the reservation itself, once every other check passed (prechecksAt).
	if needOut != nil {
		needOut.Set(need)
	}
	if availableOut != nil {
		*availableOut = available
	}
	if k := lp.WorkerBondOrderValueMultiple; k != 0 {
		value, err := orderValue(o.GetGenerationParams().GetMaxOutputTokens(), o.GetPriceBid().GetAtomicUnits(), scope.Profile.Profile.PricingProfile.VerifyRatioBPS)
		if err != nil {
			return bond, refuse(reasonInvalid, classOrderInvalid, "order value: %v", err), nil
		}
		required := value.Mul(value, big.NewInt(int64(k)))
		// A small margin over the chain's rule, so a bond that only just
		// meets it is not taken to the record on a rounding of the order value.
		margin := new(big.Int).Mul(required, big.NewInt(bondOrderMultipleMarginBPS))
		margin.Add(margin, big.NewInt(9_999)).Quo(margin, big.NewInt(10_000))
		if need := new(big.Int).Add(required, margin); need.Cmp(new(big.Int).SetUint64(effective)) > 0 {
			return bond, refuse(reasonLiability, classBondBelowOrderMultiple, "bond in force %d (active %d, effective from epoch %d) is below worker_bond_order_value_multiple %d x the order's value (%s) plus a %d bps margin",
				effective, active, bond.EffectiveBondEpoch.Uint64(), k, required, bondOrderMultipleMarginBPS), nil
		}
	}
	return bond, nil, nil
}

// bondOrderMultipleMarginBPS is the margin, in basis points of k x the order
// value, a bond must clear above the chain's worker_bond_order_value_multiple
// rule before this node accepts the order.
const bondOrderMultipleMarginBPS = 100

// orderValue is worker_max + verify_max: worker_max =
// floor(max_output_tokens*price_bid/1e6), verify_max =
// floor(worker_max*verify_ratio_bps/10000).
func orderValue(maxOutputTokens uint64, priceBid string, verifyRatioBps uint32) (*big.Int, error) {
	price, ok := new(big.Int).SetString(priceBid, 10)
	if !ok || price.Sign() < 0 {
		return nil, fmt.Errorf("price_bid %q is not a decimal amount", priceBid)
	}
	workerMax := new(big.Int).Mul(new(big.Int).SetUint64(maxOutputTokens), price)
	workerMax.Quo(workerMax, big.NewInt(1_000_000))
	verifyMax := new(big.Int).Mul(workerMax, big.NewInt(int64(verifyRatioBps)))
	verifyMax.Quo(verifyMax, big.NewInt(10_000))
	return workerMax.Add(workerMax, verifyMax), nil
}

// requiredTaskLiability is KC §4.1: max(min_task_liability,
// ceil(order_value*coverage_bps/10000), floor(active_bond*slash_bps/10000))
// with order_value = worker_max + verify_max, worker_max =
// floor(max_output_tokens*price_bid/1e6), verify_max =
// floor(worker_max*verify_ratio_bps/10000).
func requiredTaskLiability(maxOutputTokens uint64, priceBid string, verifyRatioBps uint32, activeBond uint64, p chainclient.WorkerLiabilityParamsSnapshot) (*big.Int, error) {
	orderValue, err := orderValue(maxOutputTokens, priceBid, verifyRatioBps)
	if err != nil {
		return nil, err
	}
	coverage := new(big.Int).Mul(orderValue, big.NewInt(int64(p.OrderCoverageBps)))
	coverage.Add(coverage, big.NewInt(9_999)).Quo(coverage, big.NewInt(10_000))
	slash := new(big.Int).Mul(new(big.Int).SetUint64(activeBond), big.NewInt(int64(p.ObjectiveForgerySlashBps)))
	slash.Quo(slash, big.NewInt(10_000))
	out := new(big.Int).SetUint64(p.MinTaskLiability)
	for _, v := range []*big.Int{coverage, slash} {
		if v.Cmp(out) > 0 {
			out = v
		}
	}
	return out, nil
}

// checkProfile is check 4: local supported profile, not draining, and H2 on
// the committed scope. An anchor capability probe the engine did not answer
// is a failed read (retryable), not a refusal.
func (d *Dispatcher) checkProfile(ctx context.Context, modelHex string, version uint32, scope chainclient.CommittedModelSupportScope, haveScope bool, bond chainclient.ServiceBondSnapshot, taskID layout.StoredHash) (*verdict, error) {
	p, err := profileOf(modelHex, version)
	if err != nil || !d.profiles[p] {
		return refuse(reasonProfile, classProfileUnavailable, "profile %s@%d is not in supported_model_profiles", modelHex, version), nil
	}
	if _, drain := d.cfg.Local.Draining(); drain[p] {
		return refuse(reasonProfile, classProfileUnavailable, "profile %s@%d is draining", modelHex, version), nil
	}
	if !haveScope {
		return refuse(reasonProfile, classProfileUnavailable, "no support scope on chain for %s@%d", modelHex, version), nil
	}
	if err := scopeSupportProblem(scope, bond, d.cfg.Operator, modelHex, version); err != nil {
		return refuse(reasonProfile, classProfileUnavailable, "H2: %v", err), nil
	}
	if err := anchorCapabilityProblem(ctx, d.cfg.Anchor, scope.Profile); err != nil {
		if errors.Is(err, modelservice.ErrAnchorCommitProbeFailed) {
			return nil, builderclient.Retryable(err)
		}
		return refuse(reasonProfile, classProfileUnavailable, "%v", err), nil
	}
	if err := diffusionCapabilityProblem(d.cfg.Diffusion, scope.Profile); err != nil {
		return refuse(reasonProfile, classProfileUnavailable, "%v", err), nil
	}
	if d.cfg.AuditMaterial {
		if err := auditMaterialPackagingProblem(d.cfg.Diffusion, scope.Profile); err != nil {
			return refuse(reasonProfile, classProfileUnavailable, "%v", err), nil
		}
	}
	// The Profile itself is fine; the node cannot take on its audit
	// obligation at this moment. The standing handraise already advertises
	// that (the Profile left out, or no free slot), so this answers an offer
	// that was routed before the Builder saw it. Nothing is reserved here:
	// the slot is taken with the lease (HandleOffer), and this only spares
	// an offer that cannot get one the rest of the way.
	if d.cfg.AuditOnly {
		return refuse(reasonNoCapacity, classAuditOnly, "%s", AuditOnlyReason), nil
	}
	if err := d.cfg.ChainPause.Refusal(ctx); err != nil {
		return refuse(reasonNoCapacity, classChainPaused, "%v", err), nil
	}
	if d.cfg.AnchorAdmission != nil && profileRequiresAnchorOpening(scope.Profile) {
		if err := d.cfg.AnchorAdmission.RefusalForTask(taskID); err != nil {
			return refuse(reasonNoCapacity, classAnchorAdmission, "%v", err), nil
		}
	}
	return nil, nil
}

// anchorSequenceLimit refuses an order of a Profile that requires the anchor
// commitment whose sequence could be longer than this node can open an audit
// for. An opening carries the history of every earlier position, so its size
// grows with the sequence (prompt plus generated tokens), and the chain and
// the validators bound it: an honest task whose opening is above the bound
// cannot be opened and ends in the timeout slash. The Worker has to keep such
// an order out at the offer.
//
// What is known at the offer is max_output_tokens and the input size in
// bytes, not the prompt's token count. The estimate is therefore the largest
// sequence the order allows: ceil(input_size_bytes / AnchorInputBytesPerToken)
// + max_output_tokens against the bound in effect (anchorSequenceBound), with
// AnchorInputBytesPerToken 1 by default (a prompt of
// N bytes is at most N tokens before the chat template). It errs towards
// refusing: the generation may stop far short of its budget, and a prompt is
// usually three to four bytes per token; a larger AnchorInputBytesPerToken
// trades that margin for orders taken.
func (d *Dispatcher) anchorSequenceLimit(o *taskv1.TaskOrderV3) *verdict {
	limit, source := d.anchorSequenceBound()
	if limit == 0 {
		if !d.cfg.AnchorRequireSequenceLimit {
			return nil
		}
		// No bound is known: neither the operator nor the sidecar has said
		// how long a sequence this engine can open an audit for. Taking the
		// order would bet the bond on its opening fitting.
		return refuse(reasonNoCapacity, classAnchorSequenceLimitUnknown,
			"no sequence limit for anchor audits is known: set dispatch.anchor_max_sequence_tokens or run an anchor sidecar that publishes opening_max_rows in its admission signal")
	}
	per := d.cfg.AnchorInputBytesPerToken
	if per == 0 {
		per = 1
	}
	in := o.GetInputSizeBytes()
	prompt := in / per
	if in%per != 0 {
		prompt++
	}
	out := uint64(o.GetGenerationParams().GetMaxOutputTokens())
	if total := prompt + out; total < prompt || total > limit {
		return refuse(reasonNoCapacity, classAnchorSequenceTooLong,
			"an anchor audit of this order could need an opening over up to %d prompt + %d generated tokens, above the limit %d (%s)",
			prompt, out, limit, source)
	}
	return nil
}

// anchorSequenceBound is the sequence limit in effect and where it comes
// from, in sequence tokens: the smaller of dispatch.anchor_max_sequence_tokens
// and opening_max_rows + 1 from the anchor sidecar's admission signal,
// whichever are known; 0 when neither is. The order is refused when its
// worst-case prompt + max output - 1 rows exceed opening_max_rows.
func (d *Dispatcher) anchorSequenceBound() (limit uint64, source string) {
	limit, source = d.cfg.AnchorMaxSequenceTokens, "dispatch.anchor_max_sequence_tokens"
	if rows, ok := d.cfg.AnchorAdmission.MaxRows(); ok {
		// Rows are prompt + generated - 1, so rows R allow a sequence of
		// R + 1 tokens.
		if seq := rows + 1; seq > rows && (limit == 0 || seq < limit) {
			limit, source = seq, "opening_max_rows of the anchor admission signal"
		}
	}
	return limit, source
}

// diffusionOrder is the order half of wire ANCHOR_DIFFUSION_STEP_SAMPLING_V1
// section 4.1 for an image or video profile: an order whose W names no open
// spec of the profile's registry entry, or a spec of the other task type, has
// no full request and is refused INVALID_TICKET (the dispatch Builder's
// fault, not counted against this node); one this node cannot serve is
// refused PROFILE_UNAVAILABLE. The input itself is read and checked before the
// accept (offerInputCheck), and again when the request is built.
func (d *Dispatcher) diffusionOrder(o *taskv1.TaskOrderV3, profile chainclient.CurrentModelProfileSnapshot) *verdict {
	err := d.cfg.Diffusion.CheckOrder(profile.Profile, o.GetGenerationParams().GetMaxOutputTokens(), uint32(o.GetTaskType()))
	var noRequest *imgvid.RequestError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &noRequest):
		return refuse(reasonInvalid, classDiffusionNoRequest, "%v", err)
	default:
		return refuse(reasonProfile, classProfileUnavailable, "%v", err)
	}
}

// checkPrice is check 6's hard part: price_bid >= local min_price_bid.
func (d *Dispatcher) checkPrice(o *taskv1.TaskOrderV3, modelHex string, version uint32) *verdict {
	floor := d.cfg.MinPriceBid[config.MinPriceBidKey(modelHex, version)]
	if floor == 0 {
		return refuse(reasonProfile, classPriceBelowMin, "no min_price_bid for %s@%d (H4)", modelHex, version)
	}
	price, err := strconv.ParseUint(o.GetPriceBid().GetAtomicUnits(), 10, 64)
	if err != nil && !errors.Is(err, strconv.ErrRange) {
		return refuse(reasonInvalid, classOrderInvalid, "price_bid: %v", err)
	}
	if err == nil && price < floor {
		return refuse(reasonProfile, classPriceBelowMin, "price_bid %d is below min_price_bid %d", price, floor)
	}
	return nil
}

// checkInput is check 7.
func (d *Dispatcher) checkInput(t *taskv1.DispatchTicketV1, o *taskv1.TaskOrderV3) *verdict {
	if !bytes.Equal(t.GetInputHash(), o.GetInputHash()) {
		return refuse(reasonInvalid, classInputMismatch, "ticket input_hash differs from the order's")
	}
	return d.localLimits(o)
}

// localLimits is the part of check 7 that reads no chain state: this node's
// own bounds on the order's input size and output budget.
func (d *Dispatcher) localLimits(o *taskv1.TaskOrderV3) *verdict {
	if o.GetInputSizeBytes() > d.cfg.MaxInputBytes {
		return refuse(reasonNoCapacity, classInputTooLarge, "input_size_bytes %d exceeds the local limit %d", o.GetInputSizeBytes(), d.cfg.MaxInputBytes)
	}
	// The engine refuses a request whose output budget does not fit its
	// context length, however short the answer would have been; an offer for
	// one is turned down here, while the Builder can still give the order to
	// another Worker, rather than accepted and failed.
	// An image or video order's max_output_tokens is W, work units of the
	// spec, not tokens: the token budget does not bound it (the spec check in
	// diffusionOrder does).
	if limit, budget := d.cfg.MaxOutputTokens, o.GetGenerationParams().GetMaxOutputTokens(); limit != 0 && uint64(budget) > limit &&
		!nodewire.IsDiffusionTaskType(uint32(o.GetTaskType())) {
		return refuse(reasonNoCapacity, classOutputBudgetTooLarge, "max_output_tokens %d exceeds the local limit %d", budget, limit)
	}
	return nil
}
