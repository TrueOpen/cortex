package daemon

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/wire/dispatch"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/dispatchstream"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/store"
	"github.com/TrueOpen/cortex/internal/store/layout"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// HandleOffer answers one DispatchOfferV1 from builder, the stream's
// authenticated peer (CD §5.1 checks 1–7, §5.2 W1–W4). Every chain fact is
// read at one committed height, before the work lock is taken (I3); under the
// lock the record is checked again and the answer is persisted and enqueued.
func (d *Dispatcher) HandleOffer(ctx context.Context, builder string, offer *nexusv1.DispatchOfferV1) (retErr error) {
	enq, ok := d.cfg.Builders[builder]
	if !ok {
		return d.drop(ctx, builder, layout.StoredHash{}, fmt.Errorf("offer from unconfigured Builder %s", builder))
	}
	t, so := offer.GetTicket(), offer.GetSignedOrder()
	if t == nil || so.GetOrder() == nil {
		return d.drop(ctx, builder, layout.StoredHash{}, errors.New("offer carries no ticket or no signed order"))
	}
	digest, err := dispatchwire.Digest(t)
	if err != nil {
		return d.drop(ctx, builder, layout.StoredHash{}, err)
	}
	ticket := layout.StoredHash(digest)
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	switch {
	case err == nil && rec.State != layout.DispatchOffered:
		// The first answer is final; a redelivery is answered from the
		// record and never re-evaluated (CD §7.2 I1a).
		if err := d.lock(ctx); err != nil {
			return err
		}
		defer d.unlock()
		if in := d.usableInlineInput(offer, so.GetOrder()); len(in) > 0 && dispatch.VerifyInlineOfferInput(in, rec.InputSizeBytes, rec.InputHash[:]) == nil {
			d.putInlineInput(ticket, in)
			defer d.dropInlineInput(ticket)
		}
		return d.resumeCurrent(ctx, enq, ticket)
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return builderclient.Retryable(fmt.Errorf("read dispatch record: %w", err))
	}
	deadline := d.noteReceipt(ticket, t.GetAcceptDeadlineMs(), rec, err == nil)
	ctx, timing := withOfferTiming(ctx)
	defer func() { d.logOfferTiming(timing, builder, ticket, deadline, retErr) }()
	if !d.cfg.Now().Add(d.cfg.AcceptSignMargin).Before(deadline) {
		// C4, before any chain read: nothing could be signed in time.
		if err := d.lock(ctx); err != nil {
			return err
		}
		defer d.unlock()
		return d.drop(ctx, builder, ticket, fmt.Errorf("accept_deadline_ms %d leaves no time to answer (C4)", t.GetAcceptDeadlineMs()))
	}
	evalStart := d.cfg.Now()
	evalWall := time.Now()
	ev, dropErr, err := d.evaluateOffer(ctx, builder, t, so)
	if err == nil && dropErr != nil {
		ev, dropErr, err = d.evaluateAtEpochStart(ctx, builder, t, so, deadline, ev, dropErr)
	}
	timing.since("eval", evalWall)
	if err != nil {
		return err
	}
	if d.cfg.Logger.Enabled(ctx, slog.LevelDebug) {
		d.cfg.Logger.Debug("dispatch offer evaluated", "ticket", ticket.String(), "task_hash", hex.EncodeToString(t.GetTaskHash()),
			"eval_ms", d.cfg.Now().Sub(evalStart).Milliseconds(), "warm", d.warmHeight() != 0 && ev.height == d.warmHeight(),
			"left_ms", deadline.Sub(d.cfg.Now()).Milliseconds())
	}
	lockWall := time.Now()
	if err := d.lock(ctx); err != nil {
		return err
	}
	timing.since("lock_wait", lockWall)
	defer d.unlock()
	// The answer's local writes (W1 offer, supersede, lease, signed answer,
	// outbox entry) are committed without a WAL sync each and made durable by
	// one sync right before the answer can leave the process: before an accept
	// is flushed onto the stream (flushDurable) and, for everything else the
	// session sends after this Handler returns, here at return -- before the
	// work lock is released, so neither the sweep nor a redelivery acts on a
	// record that is not durable yet. A crash before that sync leaves a prefix
	// of these writes, i.e. a state the per-write syncs could also have left;
	// see store.WithDeferredSync. Only the writes of this Handler and of what it
	// calls synchronously are deferred; the diffusion input check keeps its own
	// synced writes, and the runner is woken only after a sync
	// (StartDispatchedInfer).
	base := ctx
	ctx = store.WithDeferredSync(ctx)
	defer func() {
		if err := d.cfg.Store.SyncWAL(base); err != nil {
			d.cfg.Logger.Error("dispatch offer: WAL sync before release failed", "ticket", ticket.String(), "err", err)
		}
	}()
	if dropErr != nil {
		return d.drop(ctx, builder, ticket, dropErr)
	}
	// M-c: the standing handraise may have expired while this offer waited.
	if err := d.checkHandraise(builder, ev.height); err != nil {
		return d.drop(ctx, builder, ticket, err)
	}
	switch rec, err = layout.GetDispatchRecord(ctx, d.cfg.Store, ticket); {
	case err == nil && rec.State != layout.DispatchOffered:
		if in := d.usableInlineInput(offer, so.GetOrder()); len(in) > 0 && dispatch.VerifyInlineOfferInput(in, rec.InputSizeBytes, rec.InputHash[:]) == nil {
			d.putInlineInput(ticket, in)
			defer d.dropInlineInput(ticket)
		}
		return d.resume(ctx, enq, rec) // answered or revoked while we read
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return builderclient.Retryable(fmt.Errorf("read dispatch record: %w", err))
	}

	// W1: ticket and order are durable before any answer.
	persistWall := time.Now()
	rec, err = d.persistOffer(ctx, builder, ticket, t, so.GetOrder(), ev, deadline)
	timing.since("persist", persistWall)
	if errors.Is(err, layout.ErrConflict) {
		return d.drop(ctx, builder, ticket, err)
	}
	if err != nil {
		return builderclient.Retryable(err)
	}
	if rec.State != layout.DispatchOffered {
		return d.resume(ctx, enq, rec) // its revoke arrived first
	}
	if ev.verdict == nil {
		// M-c: local readiness and drain read before the lock are read again
		// under it, before any lease is taken.
		ev.verdict = d.localStop(ctx, rec)
	}
	if ev.verdict != nil {
		if ev.verdict.class == classAnchorAdmission {
			if err := d.closeHandraiseBeforeAdmissionReject(ctx, builder, rec); err != nil {
				return err
			}
		}
		if ev.verdict.class == classNodeIneligible {
			d.withdrawBeforeReject(ctx, rec)
		}
		return d.reject(ctx, enq, rec, t, ev.nonce, ev.verdict)
	}
	inline := d.usableInlineInput(offer, so.GetOrder())
	if ev.diffusion != "" {
		inline = nil // an image, video or speech order: its input is read and checked as before
	}
	if len(inline) > 0 {
		// Inline input is checked against the ticket's and the order's
		// input_hash and input_size_bytes before an earlier round is replaced
		// or a slot taken; a mismatch is refused INVALID_TICKET and never
		// reaches the engine.
		if err := dispatch.VerifyInlineOfferInput(inline, rec.InputSizeBytes, rec.InputHash[:]); err != nil {
			v := refuse(reasonInvalid, classInlineInputMismatch, "%v", err)
			v.builderSide = true
			return d.reject(ctx, enq, rec, t, ev.nonce, v)
		}
	}
	// W3: only a round that passed every check replaces an older one, and
	// before capacity is judged (M2).
	if err := d.supersede(ctx, builder, t, ticket); err != nil {
		return err
	}

	// The audit obligation is taken on here, with the lease, and so is its
	// admission slot (ADR-0040): checked and taken in one step under the
	// gate's lock, so the offers accepted against one signal never outnumber
	// its slots. Without a slot the handraise is re-signed first, as for a
	// full engine, and the offer refused NO_CAPACITY. A slot taken for a
	// lease that is then not acquired goes straight back; one taken for an
	// accepted ticket is given back with its lease (releaseLease) or when
	// the sidecar lists the task as seen.
	slotTaken := false
	if ev.anchor {
		taken, aerr := d.cfg.AnchorAdmission.Reserve(ticket, rec.TaskID)
		if aerr != nil {
			if err := d.closeHandraiseBeforeAdmissionReject(ctx, builder, rec); err != nil {
				return err
			}
			return d.reject(ctx, enq, rec, t, ev.nonce, refuse(reasonNoCapacity, classAnchorAdmission, "%v", aerr))
		}
		slotTaken = taken
	}
	// Check 5 and W3: the lease is the capacity reservation.
	leaseWall := time.Now()
	ok, err = d.cfg.Leases.Acquire(ctx, layout.WorkerLease{
		TicketHash: ticket, TaskID: rec.TaskID, ModelID: rec.ModelID, ProfileVersion: rec.ProfileVersion,
		Builder: builder, ExpiryHeight: rec.ClaimFromHeight,
	})
	timing.since("lease", leaseWall)
	if err != nil {
		if slotTaken {
			d.cfg.AnchorAdmission.Release(ticket)
		}
		return builderclient.Retryable(fmt.Errorf("acquire lease: %w", err))
	}
	if !ok {
		if slotTaken {
			d.cfg.AnchorAdmission.Release(ticket)
		}
		// CD §5.1: a capacity change re-signs the standing handraise before
		// the reject, so a reject never contradicts the newest offer. Only
		// this Builder's handraise matters here.
		if cur, found := d.cfg.Handraise.Current(builder); found && !cur.Withdrawn && cur.State.FreeSlots > 0 {
			if err := d.cfg.Handraise.RefreshCapacity(ctx, builder); err != nil {
				return builderclient.Retryable(fmt.Errorf("re-sign the standing handraise before a capacity reject: %w", err))
			}
		}
		return d.reject(ctx, enq, rec, t, ev.nonce, refuse(reasonNoCapacity, classNoFreeSlot, "no free slot"))
	}
	// The slot is taken from here on, whether this offer ends in an accept or
	// not: the other Builders are told now (a fast shrink, off this lock), not
	// after the input check and the accept, so they stop offering it. The
	// offering Builder is told after the accept, as before.
	d.cfg.Handraise.ShrinkSoon(builder)
	// C4 N5: room for the order's audit material, should it be sampled, is
	// held in the key directory from the accept. Without room the order is
	// refused NO_CAPACITY; it is never taken and then found without room.
	if d.cfg.AuditMaterial && d.cfg.MaterialRoom != nil {
		tokens := so.GetOrder().GetGenerationParams().GetMaxOutputTokens()
		if tokens == 0 {
			// R2: an order without max_tokens may run to the longest output
			// this node or the chain admits.
			tokens = max(d.cfg.MaxOutputTokens, ev.params.MaxPrerecordOutputTokens)
		}
		bytes := auditMaterialReservation(rec.InputSizeBytes, tokens, ev.diffusion != "")
		expires := max(so.GetOrder().GetOrderExpireHeight(), ev.height) + d.cfg.MaterialReservationGraceBlocks
		d.roomMu.RLock()
		rerr := d.cfg.MaterialRoom.Reserve(rec.TaskID, bytes, expires)
		d.roomMu.RUnlock()
		if rerr != nil {
			// The lease goes back, and the audit slot with it.
			if err := d.releaseLease(ctx, ticket); err != nil {
				return err
			}
			return d.reject(ctx, enq, rec, t, ev.nonce, refuse(reasonNoCapacity, classMaterialRoom, "%v", rerr))
		}
	}
	if len(inline) > 0 {
		d.putInlineInput(ticket, inline)
		defer d.dropInlineInput(ticket)
		return d.accept(ctx, enq, rec, t, ev.nonce)
	}
	if ev.diffusion != "" {
		// The input is read and checked first; the answer follows the check
		// (offerInputCheck), the lease held meanwhile. It runs on its own and
		// keeps synced writes: the deferred writes so far are synced first.
		syncWall := time.Now()
		if err := d.cfg.Store.SyncWAL(base); err != nil {
			return builderclient.Retryable(fmt.Errorf("sync dispatch writes: %w", err))
		}
		timing.since("sync_wal", syncWall)
		answerWall := time.Now()
		started, err := d.startOfferInputCheck(base, enq, rec, t, so.GetOrder(), ev.nonce, ev.diffusion)
		if started || err != nil {
			if started {
				timing.since("answer", answerWall)
				timing.setOutcome("input_check")
			}
			return err
		}
	}
	return d.accept(ctx, enq, rec, t, ev.nonce)
}

// usableInlineInput is the offer's inline_input when this node uses it: inline
// input is on (InlineInputMaxBytes > 0), the bytes are within that bound, and
// the order is a text order (wire dispatch.InlineInputTaskType). Otherwise it
// is nil and the offer is handled as one without inline input: the input is
// read from the Builder after the accept. A Builder that sends inline input
// this node did not declare, above what it declared or for another kind of
// order breaks the contract; not using the bytes costs this node nothing
// (the frame was within the one frame bound either way), where a reject
// would count against it.
func (d *Dispatcher) usableInlineInput(offer *nexusv1.DispatchOfferV1, o *taskv1.TaskOrderV3) []byte {
	inline := offer.GetInlineInput()
	if len(inline) == 0 {
		return nil
	}
	limit := d.cfg.InlineInputMaxBytes
	if limit == 0 || uint64(len(inline)) > limit || !dispatch.InlineInputTaskType(uint32(o.GetTaskType())) {
		d.cfg.Logger.Warn("inline offer input not used: it is off here, above this node's bound, or not a text order; the input is read after the accept",
			"inline_bytes", len(inline), "inline_input_max_bytes", limit, "task_type", uint32(o.GetTaskType()))
		return nil
	}
	return inline
}

// closeHandraiseBeforeAdmissionReject is CD §5.1 "a capacity change re-signs
// the standing handraise before the reject" for the anchor admission gate.
//
// The Dispatcher reads the gate on every offer, the standing handraise once
// per evaluation pass, so an offer can meet the closed gate while the last
// handraise this Builder holds still lists the Profile with free slots. One
// evaluation runs now, and what it signs enters the same Builder outbox before
// the reject. A node whose only servable Profiles require kind 5 withdraws
// there (zero free slots). Once the current handraise is a withdrawal or no
// longer lists the Profile there is nothing to re-sign.
//
// This ends the offers that follow; it does not take back this one. The
// gateway notes whether the Worker had a free slot when it issues the ticket,
// and counts a signed reject against the reject rate by that note, so an offer
// issued before the withdrawal reached it is counted.
func (d *Dispatcher) closeHandraiseBeforeAdmissionReject(ctx context.Context, builder string, rec layout.DispatchRecord) error {
	p, err := profileOf(rec.ModelID, rec.ProfileVersion)
	if err != nil {
		return nil
	}
	cur, found := d.cfg.Handraise.Current(builder)
	if !found || cur.Withdrawn || cur.State.FreeSlots == 0 || !slices.Contains(cur.State.Profiles, p) {
		return nil
	}
	if err := d.cfg.Handraise.RefreshCapacity(ctx, builder); err != nil {
		return builderclient.Retryable(fmt.Errorf("re-sign the standing handraise before an anchor admission reject: %w", err))
	}
	return nil
}

// withdrawBeforeReject takes the standing handraise back before an offer is refused because this
// node takes no new work, so that the Builder stops offering. The refused offer still counts in
// the reject rate when its ticket was issued before the withdrawal arrived
// (closeHandraiseBeforeAdmissionReject). It is refused either way: a handraise that cannot be
// signed now expires.
func (d *Dispatcher) withdrawBeforeReject(ctx context.Context, rec layout.DispatchRecord) {
	if err := d.closeHandraiseBeforeAdmissionReject(ctx, rec.Builder, rec); err != nil {
		d.cfg.Logger.Warn("the standing handraise could not be withdrawn before the reject", "builder", rec.Builder, "ticket", rec.TicketHash.String(), "err", err)
	}
}

// offerEval is what one offer evaluation read and decided before the lock.
type offerEval struct {
	traw, oraw []byte // ticket and order exactly as received, encoded once
	height     uint64 // the committed height every read was pinned to
	params     chainclient.DispatchParamsSnapshot
	nonce      uint64   // this node's current service_authorization_nonce
	verdict    *verdict // nil: accept if capacity allows
	// anchor: the Profile requires WORKER_ANCHOR_OPENING; accepting takes on
	// an audit obligation and, under a slot signal, an admission slot.
	anchor bool
	// diffusion is the registration_hash of an image, video or speech
	// order's profile: its input is read and checked before the accept.
	diffusion string
}

// epochStartPoll is how often evaluateAtEpochStart reads the committed height again.
const epochStartPoll = 50 * time.Millisecond

// evaluateAtEpochStart gives an offer dropped for its VRF epoch one more evaluation when the
// order's earliest_submit_height is above the height it was evaluated at: the first block of a new
// epoch carries the epoch-start beacon, a Builder dispatches an order once its head is one block
// below earliest_submit_height, and this node's committed height is cached, so an order whose
// earliest_submit_height opens an epoch was dropped ("verified epoch-start beacon is unavailable")
// although the block was on chain or about to be (D9 item 6; OFF P0 §5: the gateway resent the
// order on another session, +650 ms first token). The committed height is read afresh until it
// reaches earliest_submit_height, within what the accept window leaves (AcceptSignMargin kept for
// signing); otherwise the first answer stands.
func (d *Dispatcher) evaluateAtEpochStart(ctx context.Context, builder string, t *taskv1.DispatchTicketV1, so *taskv1.SignedOrderV2,
	deadline time.Time, ev offerEval, dropErr error) (offerEval, error, error) {
	esh := so.GetOrder().GetEarliestSubmitHeight()
	if !errors.Is(dropErr, dispatchwire.ErrTicketEpoch) || esh <= ev.height || esh > ev.height+2 {
		return ev, dropErr, nil
	}
	for {
		height, err := d.chain.CommittedHeight(chainclient.WithMinCommittedHeight(ctx, esh))
		if err == nil {
			return d.evaluateOfferAt(ctx, builder, t, so, height)
		}
		if !chainclient.IsRetryable(err) || !d.cfg.Now().Add(d.cfg.AcceptSignMargin+epochStartPoll).Before(deadline) {
			return ev, dropErr, nil
		}
		select {
		case <-ctx.Done():
			return ev, dropErr, nil
		case <-time.After(epochStartPoll):
		}
	}
}

// evaluateOffer runs check 1, the rotation stop (issue #83) and checks 2–7
// at one committed height, without the work lock. drop is a check-1 failure
// (no reject is signed); err is a failed read (retryable).
func (d *Dispatcher) evaluateOffer(ctx context.Context, builder string, t *taskv1.DispatchTicketV1, so *taskv1.SignedOrderV2) (ev offerEval, drop, err error) {
	// #107: at the held read-ahead height (RunWarm) the offer is answered
	// from facts already read, the Session included once one of its orders
	// was seen. Only an accept is decided there: a drop, a reject or a failed
	// read is decided again at the committed height, since the held height
	// may predate the Session or a change of key or bond.
	d.noteSession(so.GetOrder().GetSessionId())
	timing := offerTimingFrom(ctx)
	coldReason := "no_warm_set"
	if d.chain.WarmHeight() != 0 {
		coldReason = "warm_set_lagging"
	}
	if h := d.warmHeight(); h != 0 {
		warmWall := time.Now()
		// An order above this node's own limits is refused whatever the
		// chain says about its Session, so that reject is decided here too,
		// from the held set alone: the Session read it skips is the one read
		// of a first order that is never read ahead, and on a slow link it
		// can outlast the accept window, turning a reject the Builder could
		// have acted on into a timeout.
		if v := d.localLimits(so.GetOrder()); v != nil {
			if ev, ok := d.refuseLocallyAt(ctx, builder, t, so, h, v); ok {
				timing.since("warm_eval", warmWall)
				timing.setPath("local", "")
				return ev, nil, nil
			}
			coldReason = "warm_not_accept"
		} else {
			ev, drop, err := d.evaluateOfferAt(ctx, builder, t, so, h)
			if err == nil && drop == nil && ev.verdict == nil {
				timing.since("warm_eval", warmWall)
				timing.setPath("warm", "")
				return ev, nil, nil
			}
			switch {
			case err != nil:
				coldReason = "warm_read_failed"
			case drop != nil:
				coldReason = "warm_check1_failed"
			default:
				coldReason = "warm_not_accept"
			}
		}
		timing.since("warm_eval", warmWall)
	}
	timing.setPath("cold", coldReason)
	heightWall := time.Now()
	height, err := d.chain.CommittedHeight(ctx)
	timing.since("committed_height", heightWall)
	if err != nil {
		return ev, nil, builderclient.Retryable(fmt.Errorf("committed height: %w", err))
	}
	return d.evaluateOfferAt(ctx, builder, t, so, height)
}

// refuseLocallyAt prepares the reject of an order above this node's local
// limits (v) at the held read-ahead height: check 1 and this node's nonce,
// both from facts the held set carries, and nothing about the Session. ok is
// false whenever that is not enough to sign a reject -- the ticket does not
// pass check 1 there, a read failed, either side's key is rotating -- and the
// offer is then evaluated in full at the committed height, as before.
func (d *Dispatcher) refuseLocallyAt(ctx context.Context, builder string, t *taskv1.DispatchTicketV1, so *taskv1.SignedOrderV2, height uint64, v *verdict) (ev offerEval, ok bool) {
	ev.height = height
	if err := d.checkHandraise(builder, height); err != nil {
		return ev, false
	}
	tc, builderPendingAt, err := d.ticketContext(ctx, builder, t, so.GetOrder(), height)
	if err != nil || builderPendingAt != 0 || dispatchwire.CheckTicket(t, tc) != nil {
		return ev, false
	}
	if ev.traw, err = dispatchwire.Raw(t); err != nil {
		return ev, false
	}
	if ev.oraw, err = dispatchwire.Raw(so); err != nil {
		return ev, false
	}
	key, err := d.chain.CurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, d.cfg.Operator, height)
	if err != nil || key.Status != "ACTIVE" || key.HasPendingRotation {
		return ev, false
	}
	ev.nonce, ev.verdict = key.AuthorizationNonce.Uint64(), v
	return ev, true
}

// evaluateOfferAt runs checks 1-7 with every chain read pinned to height.
func (d *Dispatcher) evaluateOfferAt(ctx context.Context, builder string, t *taskv1.DispatchTicketV1, so *taskv1.SignedOrderV2, height uint64) (ev offerEval, drop, err error) {
	ev.height = height
	// Check 1: legitimacy.
	if err := d.checkHandraise(builder, height); err != nil {
		return ev, err, nil
	}
	timing := offerTimingFrom(ctx)
	prefetchWall := time.Now()
	pre := d.prefetchOffer(ctx, builder, so.GetOrder(), height)
	timing.since("prefetch", prefetchWall)
	tc, builderPendingAt, err := d.ticketContext(ctx, builder, t, so.GetOrder(), height)
	if err != nil {
		if builderclient.IsRetryable(err) {
			return ev, nil, err
		}
		return ev, err, nil
	}
	if err := dispatchwire.CheckTicket(t, tc); err != nil {
		return ev, err, nil
	}
	if ev.traw, err = dispatchwire.Raw(t); err != nil {
		return ev, err, nil
	}
	if ev.oraw, err = dispatchwire.Raw(so); err != nil {
		return ev, err, nil
	}
	// The Session freezes its dispatch policy (wire b30fba8): the record
	// deadline behind D_ticket is the Session's, not the current Task params.
	// Check 2 reads the same snapshot; nil means the session is not on chain.
	var session *chainclient.SessionSnapshot
	if sid := so.GetOrder().GetSessionId(); len(sid) == 32 {
		s, err := pre.session, pre.sessionErr
		switch {
		case err == nil:
			session, ev.params = &s, s.Dispatch
		case !errors.Is(err, chainclient.ErrNotFound):
			return ev, nil, builderclient.Retryable(fmt.Errorf("session: %w", err))
		}
	}
	// issue #83: after check 1, before any accept. A pending rotation of this
	// node's service key refuses new tickets with a signed NO_CAPACITY reject
	// (Q3); accepted ones finish under the current (old) key.
	keyWall := time.Now()
	key, err := d.chain.CurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, d.cfg.Operator, height)
	timing.since("service_key", keyWall)
	if err != nil {
		return ev, nil, builderclient.Retryable(fmt.Errorf("Cortex service key: %w", err))
	}
	if key.Status != "ACTIVE" {
		return ev, fmt.Errorf("this node's service key is %s; nothing can be signed", key.Status), nil
	}
	ev.nonce = key.AuthorizationNonce.Uint64()
	if key.HasPendingRotation {
		ev.verdict = refuse(reasonNoCapacity, classRotationPending,
			"service key rotation pending (effective at %d)", key.PendingRotation.EffectiveHeight)
		return ev, nil, nil
	}
	if builderPendingAt != 0 {
		v := refuse(reasonInvalid, classBuilderRotationPending, "Builder %s service key rotates at %d; order earliest_submit_height %d is not before it",
			builder, builderPendingAt, so.GetOrder().GetEarliestSubmitHeight())
		v.builderSide = true
		ev.verdict = v
		return ev, nil, nil
	}
	// Checks 2, 2a, 3, 4, 6, 7.
	checksWall := time.Now()
	ev.verdict, ev.anchor, ev.diffusion, err = d.prechecks(ctx, t, so, ev.oraw, session, height)
	timing.since("prechecks", checksWall)
	return ev, nil, err
}

// offerPrefetch is the Session read prefetchOffer made; the Session is per
// order and is not memoised, so it is handed over instead.
type offerPrefetch struct {
	session    chainclient.SessionSnapshot
	sessionErr error
}

// prefetchOffer issues together every chain read an offer evaluation makes at
// height. They are independent of one another, and the Builder's accept
// window is a few hundred ms (nexus defaults to 300 ms for the lowest RTT
// tier), so read one after another a short chain stall alone outlasts it.
// Successes land in the per-height memo, from which the checks then read in
// their original order; a failure is not memoised, so the check that needs
// the value reads again and reports its own error, as before.
func (d *Dispatcher) prefetchOffer(ctx context.Context, builder string, o *taskv1.TaskOrderV3, height uint64) offerPrefetch {
	var pre offerPrefetch
	var wg sync.WaitGroup
	if sid := o.GetSessionId(); len(sid) == 32 {
		wg.Go(func() { pre.session, pre.sessionErr = d.chain.SessionAt(ctx, sid, height) })
	}
	modelHex, version := hex.EncodeToString(o.GetModelId()), strconv.FormatUint(uint64(o.GetProfileVersion()), 10)
	for _, read := range []func(){
		func() { _, _ = d.chain.CurrentServiceKey(ctx, chainclient.ParticipantTypeBuilder, builder, height) },
		func() { _, _ = d.chain.OrderVrfKeyAt(ctx, builder, o.GetEarliestSubmitHeight(), height) },
		func() { _, _ = d.chain.DispatchEpochAt(ctx, o.GetEarliestSubmitHeight(), height) },
		func() {
			_, _ = d.chain.CurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, d.cfg.Operator, height)
		},
		func() { _, _ = d.chain.BuilderSetAt(ctx, height) },
		func() { _, _ = d.chain.ModelSupportScopeAt(ctx, d.cfg.Operator, modelHex, version, height) },
		func() { _, _ = d.chain.CortexNodeAt(ctx, d.cfg.Operator, height) },
		func() { _, _ = d.chain.ServiceBondAt(ctx, d.cfg.Operator, height) },
		func() { _, _ = d.chain.WorkerLiabilityParamsAt(ctx, height) },
	} {
		wg.Go(read)
	}
	wg.Wait()
	return pre
}

// localStop is the local part of checks 3 and 4 (workload readiness, node
// and profile drain) on current values.
func (d *Dispatcher) localStop(ctx context.Context, rec layout.DispatchRecord) *verdict {
	if !d.cfg.Local.WorkloadReady(ctx) {
		return refuse(reasonNoCapacity, classNodeIneligible, "workload not ready")
	}
	node, profiles := d.cfg.Local.Draining()
	if node {
		return refuse(reasonNoCapacity, classNodeIneligible, "draining")
	}
	if p, err := profileOf(rec.ModelID, rec.ProfileVersion); err == nil && profiles[p] {
		return refuse(reasonProfile, classProfileUnavailable, "profile %s@%d is draining", rec.ModelID, rec.ProfileVersion)
	}
	if d.cfg.Retiring[rec.Builder] {
		return refuse(reasonNoCapacity, classBuilderRetiring, "Builder %s is being removed (dispatch.retiring_builders)", rec.Builder)
	}
	return nil
}

// checkHandraise is check 1's "the Builder is in this node's valid standing
// handraise set": the last handraise sent to it, a withdrawal included, has
// not expired by height (Q4). The short-lived copy of a drain withdrawal
// counts until that withdrawal expires: a Builder that refused the copy
// still holds the withdrawal.
func (d *Dispatcher) checkHandraise(builder string, height uint64) error {
	cur, ok := d.cfg.Handraise.Current(builder)
	if !ok {
		return fmt.Errorf("no standing handraise was sent to %s", builder)
	}
	if until := cur.validUntil(); height > until {
		return fmt.Errorf("the last standing handraise to %s expired at %d", builder, until)
	}
	return nil
}

// ticketContext builds CheckTicket's inputs at height from chain authority
// and this node's own roots. Read failures are retryable; anything else drops.
//
// pendingAt is the Builder's pending rotation activation height when the
// order's earliest_submit_height has reached it, else zero.
func (d *Dispatcher) ticketContext(ctx context.Context, builder string, t *taskv1.DispatchTicketV1, o *taskv1.TaskOrderV3, height uint64) (tc dispatchwire.TicketContext, pendingAt uint64, err error) {
	key, err := d.chain.CurrentServiceKey(ctx, chainclient.ParticipantTypeBuilder, builder, height)
	if errors.Is(err, chainclient.ErrNotFound) {
		return tc, 0, fmt.Errorf("Builder %s has no service key on chain: %w", builder, err) // check-1 drop (I6)
	}
	if err != nil {
		return tc, 0, builderclient.Retryable(fmt.Errorf("Builder %s service key: %w", builder, err))
	}
	if key.Status != "ACTIVE" {
		return tc, 0, fmt.Errorf("Builder %s service key is %s; it authorizes no live ticket", builder, key.Status)
	}
	keys, err := builderKeysOf(builder, key)
	if err != nil {
		return tc, 0, err
	}
	// wire PHASE1_CONTRACT: a Builder with a pending rotation keeps signing
	// with its current key, and Cortex rejects its tickets for an order whose
	// earliest_submit_height reaches the activation height: past it that key
	// is retired and could no longer prove the ticket.
	if key.HasPendingRotation && o.GetEarliestSubmitHeight() >= key.PendingRotation.EffectiveHeight {
		pendingAt = key.PendingRotation.EffectiveHeight
	}
	vrf, err := d.chain.OrderVrfKeyAt(ctx, builder, o.GetEarliestSubmitHeight(), height)
	if errors.Is(err, chainclient.ErrNotFound) {
		return tc, 0, fmt.Errorf("Builder %s has no VRF key on chain: %w", builder, err) // check-1 drop (I6)
	}
	if err != nil {
		return tc, 0, builderclient.Retryable(fmt.Errorf("Builder %s VRF key: %w", builder, err))
	}
	ep, err := d.chain.DispatchEpochAt(ctx, o.GetEarliestSubmitHeight(), height)
	if err != nil {
		return tc, 0, builderclient.Retryable(fmt.Errorf("epoch beacon: %w", err))
	}
	// HoldsRoot, not HeldRootDigests: any retained root counts, and the
	// store validates the record it answers from.
	var root [32]byte
	copy(root[:], t.GetHandraiseRootDigest())
	held, err := d.cfg.Handraise.HoldsRoot(ctx, builder, root)
	if err != nil {
		return tc, 0, builderclient.Retryable(fmt.Errorf("handraise roots: %w", err))
	}
	vrfKey := vrf.ActivePubkey
	epoch := o.GetEarliestSubmitHeight() / ep.EpochLengthBlocks
	if vrf.PendingPubkey != nil && epoch >= vrf.PendingFromEpoch {
		vrfKey = vrf.PendingPubkey
	} else if epoch < vrf.ActiveFromEpoch {
		return tc, 0, fmt.Errorf("Builder %s VRF key is active from epoch %d; the key for epoch %d is not readable", builder, vrf.ActiveFromEpoch, epoch)
	}
	tc = dispatchwire.TicketContext{
		ChainID: d.cfg.ChainID, BuilderOperator: builder, SelfOperator: d.cfg.Operator,
		BuilderKeys: keys, BuilderVRFPubKey: vrfKey, EpochLengthBlocks: ep.EpochLengthBlocks,
		EarliestSubmitHeight: o.GetEarliestSubmitHeight(), HeldRootDigests: map[[32]byte]bool{root: held},
	}
	if ep.Verified {
		tc.Beacon = dispatchwire.NewVerifiedBeacon(ep.BeaconHeight, ep.Randomness)
	}
	return tc, pendingAt, nil
}

func (d *Dispatcher) persistOffer(ctx context.Context, builder string, ticket layout.StoredHash, t *taskv1.DispatchTicketV1,
	order *taskv1.TaskOrderV3, ev offerEval, deadline time.Time) (layout.DispatchRecord, error) {
	traw, oraw, p := ev.traw, ev.oraw, ev.params
	rec := layout.DispatchRecord{
		TicketHash: ticket, OrderSequence: t.GetOrderSequence(), DispatchRound: t.GetDispatchRound(), Builder: builder,
		ModelID: hex.EncodeToString(order.GetModelId()), ProfileVersion: order.GetProfileVersion(), InputSizeBytes: order.GetInputSizeBytes(),
		Ticket: traw, SignedOrder: oraw, ReceivedAtUnixMs: d.cfg.Now().UnixMilli(), AcceptDeadlineUnixMs: deadline.UnixMilli(),
		ClaimFromHeight: hrAddSat(max(order.GetEarliestSubmitHeight(), t.GetBoundChangeHeight()), p.RecordDeadlineBlocks),
	}
	copy(rec.TaskID[:], t.GetTaskId())
	copy(rec.TaskHash[:], t.GetTaskHash())
	copy(rec.SessionID[:], t.GetSessionId())
	copy(rec.InputHash[:], t.GetInputHash())
	stored, _, err := layout.PutDispatchOffer(ctx, d.cfg.Store, rec)
	return stored, err
}

// resumeCurrent re-reads ticket's record under the work lock and resumes it.
func (d *Dispatcher) resumeCurrent(ctx context.Context, enq DispatchEnqueuer, ticket layout.StoredHash) error {
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("read dispatch record: %w", err))
	}
	return d.resume(ctx, enq, rec)
}

// resume answers a redelivered offer from its record. The caller holds the
// work lock.
func (d *Dispatcher) resume(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord) error {
	offerTimingFrom(ctx).setOutcome("resume")
	switch rec.State {
	case layout.DispatchRejected:
		// A crash may have come between the reject and its lease release.
		if err := d.releaseLease(ctx, rec.TicketHash); err != nil {
			return err
		}
		d.releaseMaterialRoom(ctx, rec.TaskID, false)
		return d.sendReject(ctx, enq, rec)
	case layout.DispatchAccepted:
		if rec.InputCommitted {
			return nil
		}
		return d.sendAccept(ctx, enq, rec)
	case layout.DispatchPendingClaim, layout.DispatchRecorded:
		// The Builder already holds the accept; fetching the input is the
		// sweep's.
		return nil
	}
	return d.drop(ctx, rec.Builder, rec.TicketHash, fmt.Errorf("ticket is already %s", rec.State))
}

func (d *Dispatcher) reject(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord, t *taskv1.DispatchTicketV1, nonce uint64, v *verdict) error {
	defer offerTimingFrom(ctx).since("answer", time.Now())
	d.liab.unstage(rec.TicketHash) // a reservation for a refused offer goes back (D9)
	if deadline := d.acceptDeadline(rec); !d.cfg.Now().Before(deadline) {
		return d.drop(ctx, rec.Builder, rec.TicketHash, fmt.Errorf("%s, but the accept deadline passed; nothing is signed%s", v.detail, d.answerTiming(rec.TicketHash, deadline)))
	}
	offerTimingFrom(ctx).setOutcome("reject")
	m := &taskv1.DispatchRejectV1{
		SchemaVersion: dispatchMessageSchemaVersion, ChainId: d.cfg.ChainID,
		TaskId: bytes.Clone(t.GetTaskId()), TaskHash: bytes.Clone(t.GetTaskHash()), DispatchTicketHash: bytes.Clone(rec.TicketHash[:]),
		Member: proto.Clone(t.GetTarget()).(*taskv1.CandidateMemberRefV1), ServiceAuthorizationNonce: nonce, RejectReason: v.reason,
	}
	if err := dispatchwire.SignReject(ctx, m, d.cfg.Sign); err != nil {
		return builderclient.Retryable(err)
	}
	raw, err := dispatchwire.Raw(m)
	if err != nil {
		return err
	}
	stored, err := layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.State, r.Reject, r.RejectReason, r.RejectClass, r.RejectBuilderSide, r.StateReason =
			layout.DispatchRejected, raw, int32(v.reason), v.class, v.builderSide, v.detail
		return nil
	})
	if errors.Is(err, layout.ErrConflict) {
		return fmt.Errorf("refusing to reject ticket %s: %w", rec.TicketHash, err)
	}
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("persist reject: %w", err))
	}
	if v.class == classAnchorAdmission {
		d.cfg.AnchorAdmission.noteRefusedOffer()
	}
	d.cfg.Logger.Info("dispatch ticket rejected", "builder", rec.Builder, "ticket", rec.TicketHash.String(),
		"reason", v.reason.String(), "class", v.class, "builder_side", v.builderSide, "detail", v.detail)
	// A lease an earlier attempt took for this ticket goes back (I1).
	if err := d.releaseLease(ctx, rec.TicketHash); err != nil {
		return err
	}
	d.releaseMaterialRoom(ctx, rec.TaskID, false)
	return d.sendReject(ctx, enq, stored)
}

func (d *Dispatcher) sendReject(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord) error {
	if rec.RejectSeq != 0 {
		return nil
	}
	deadline := d.acceptDeadline(rec)
	if !d.cfg.Now().Before(deadline) {
		return nil // CD §4.2.0: a reject past the accept deadline is not sent or resent
	}
	m := &taskv1.DispatchRejectV1{}
	if err := proto.Unmarshal(rec.Reject, m); err != nil {
		return fmt.Errorf("stored reject: %w", err)
	}
	seq, err := enq.Enqueue(ctx, dispatchstream.Outgoing{Message: m, ExpiresAtUnixMilli: deadline.UnixMilli()})
	if err != nil {
		return enqueueErr("reject", err)
	}
	if _, err := layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.RejectSeq = seq
		return nil
	}); err != nil {
		return builderclient.Retryable(fmt.Errorf("record reject seq: %w", err))
	}
	d.forgetDeadline(rec.TicketHash)
	return nil
}

func (d *Dispatcher) accept(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord, t *taskv1.DispatchTicketV1, nonce uint64) error {
	defer offerTimingFrom(ctx).since("answer", time.Now())
	// W4: never sign after the deadline (C4); the lease taken for it goes back.
	if deadline := d.acceptDeadline(rec); !d.cfg.Now().Add(d.cfg.AcceptSignMargin).Before(deadline) {
		return d.drop(ctx, rec.Builder, rec.TicketHash, errors.New("accept deadline passed before the accept was signed (C4)"+d.answerTiming(rec.TicketHash, deadline)))
	}
	offerTimingFrom(ctx).setOutcome("accept")
	m := &taskv1.DispatchAcceptV1{
		SchemaVersion: dispatchMessageSchemaVersion, ChainId: d.cfg.ChainID,
		TaskId: bytes.Clone(t.GetTaskId()), TaskHash: bytes.Clone(t.GetTaskHash()), DispatchTicketHash: bytes.Clone(rec.TicketHash[:]),
		Member: proto.Clone(t.GetTarget()).(*taskv1.CandidateMemberRefV1), ServiceAuthorizationNonce: nonce,
	}
	if err := dispatchwire.SignAccept(ctx, m, d.cfg.Sign); err != nil {
		return builderclient.Retryable(err) // the lease stays; the redelivered offer reuses it
	}
	digest, err := dispatchwire.Digest(m)
	if err != nil {
		return err
	}
	raw, err := dispatchwire.Raw(m)
	if err != nil {
		return err
	}
	need := d.liab.stagedNeed(rec.TicketHash)
	stored, err := layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.State, r.Accept, r.AcceptDigest = layout.DispatchAccepted, raw, layout.StoredHash(digest)
		if need != nil {
			r.LiabilityNeed = need.String()
		}
		return nil
	})
	if err == nil {
		d.liab.accepted(rec.TicketHash, d.cfg.Now())
	}
	if errors.Is(err, layout.ErrConflict) {
		if rerr := d.releaseLease(ctx, rec.TicketHash); rerr != nil {
			return rerr
		}
		d.releaseMaterialRoom(ctx, rec.TaskID, false)
		return fmt.Errorf("refusing to accept ticket %s: %w", rec.TicketHash, err)
	}
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("persist accept: %w", err))
	}
	d.cfg.Handraise.Notify() // W4: one slot fewer; the standing handraise re-signs
	d.cfg.Logger.Info("dispatch ticket accepted", "builder", rec.Builder, "ticket", rec.TicketHash.String(), "task_hash", rec.TaskHash.String())
	return d.sendAccept(ctx, enq, stored)
}

// sendAccept enqueues the stored accept (never re-signed) and the first
// input request behind it.
func (d *Dispatcher) sendAccept(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord) error {
	deadline := d.acceptDeadline(rec)
	if rec.AcceptSeq == 0 {
		if !d.cfg.Now().Before(deadline) {
			if rec.AcceptEnqueuing {
				// An enqueue was started and its outcome never recorded: the
				// accept may be in the outbox and may have been sent, so it
				// stands (Q9). S6 settles it at D_ticket.
				return nil
			}
			// Signed but never handed to the stream before the deadline: not
			// sent, not resent on reconnect, and the lease goes back (C4).
			return d.release(ctx, rec, layout.DispatchAcceptUnsent, "accept signed but not enqueued before the accept deadline")
		}
		m := &taskv1.DispatchAcceptV1{}
		if err := proto.Unmarshal(rec.Accept, m); err != nil {
			return fmt.Errorf("stored accept: %w", err)
		}
		// While AcceptEnqueuing is set the accept may already be in the
		// outbox; enqueueing the same signed bytes again is harmless (the
		// Builder dedupes by digest, and acks the copy) and is the only way
		// to be sure it is there before the deadline (M7).
		if !rec.AcceptEnqueuing {
			var err error
			if rec, err = layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
				r.AcceptEnqueuing = true
				return nil
			}); err != nil {
				return builderclient.Retryable(fmt.Errorf("record accept enqueue: %w", err))
			}
		}
		seq, err := enq.Enqueue(ctx, dispatchstream.Outgoing{Message: m, ExpiresAtUnixMilli: deadline.UnixMilli()})
		if err != nil {
			// The outbox refused it, so it is certainly not there.
			if _, uerr := layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
				r.AcceptEnqueuing = false
				return nil
			}); uerr != nil {
				return builderclient.Retryable(fmt.Errorf("enqueue accept: %w", errors.Join(err, uerr)))
			}
			return enqueueErr("accept", err)
		}
		if d.hasInlineInput(rec.TicketHash) {
			// The accept of an inline offer goes onto the stream now, ahead of
			// the writes below and of the input commit: the Builder's accept
			// window is running, and nothing local is worth a late accept.
			if err := d.flushDurable(ctx, enq, rec.TicketHash, seq); err != nil {
				return err
			}
		}
		if rec, err = layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
			r.AcceptSeq, r.AcceptEnqueuing = seq, false
			return nil
		}); err != nil {
			return builderclient.Retryable(fmt.Errorf("record accept seq: %w", err))
		}
	}
	if rec.InputRequestSeq == 0 {
		if d.inputCommitInFlight(rec.TicketHash) {
			return nil // its inline input is being committed (commitInlineInputAsync)
		}
		if input, inline := d.takeOfferInput(rec.TicketHash); input != nil && !rec.InputCommitted {
			// The offer-stage read, or the offer itself, already brought the
			// input, checked against input_hash: no second transfer. Input
			// that came inline starts the inference only once the accept is on
			// the stream and its deadline has not passed (acceptOnTheWire):
			// otherwise this node would compute an order whose Builder never
			// took the accept.
			if inline && d.cfg.AsyncInlineInputCommit && d.acceptOnTheWire(ctx, enq, rec, deadline) {
				d.commitInlineInputAsync(enq, rec, input)
				return nil
			}
			if !inline || (!d.cfg.AsyncInlineInputCommit && d.acceptOnTheWire(ctx, enq, rec, deadline)) {
				// The input commit's Pebble writes (the input's evidence index,
				// the assignment, InputCommitted) are deferred too; the input's
				// files keep their own fsyncs. StartDispatchedInfer syncs the WAL
				// before it wakes the runner, so the inference never starts from
				// a record that is not durable, and the Handler's exit sync covers
				// InputCommitted.
				err := d.commitVerifiedInput(ctx, rec, input)
				if err == nil {
					return nil
				}
				d.cfg.Logger.Warn("input read before the accept not committed; requesting it", "ticket", rec.TicketHash.String(), "err", err)
			}
		}
		// W5: the first input request rides right behind the accept and
		// expires with it, so it never goes out without the accept.
		return d.requestInput(ctx, enq, rec, deadline)
	}
	return nil
}

// flushDurable makes this Handler's deferred writes durable (one WAL sync) and
// then writes the outbox up to seq onto the stream. Nothing may reach the
// stream before the sync: the accept it carries is only answerable after a
// crash if its record survived.
func (d *Dispatcher) flushDurable(ctx context.Context, enq DispatchEnqueuer, ticket layout.StoredHash, seq uint64) error {
	if err := d.cfg.Store.SyncWAL(ctx); err != nil {
		return builderclient.Retryable(fmt.Errorf("sync dispatch writes before sending: %w", err))
	}
	written := enq.Flush(ctx, seq)
	if d.cfg.Logger.Enabled(ctx, slog.LevelDebug) {
		d.mu.Lock()
		received, deadline := d.received[ticket], d.deadline[ticket]
		d.mu.Unlock()
		now := d.cfg.Now()
		d.cfg.Logger.Debug("dispatch accept flushed", "ticket", ticket.String(), "written", written,
			"since_received_ms", now.Sub(received).Milliseconds(), "left_ms", deadline.Sub(now).Milliseconds())
	}
	return nil
}

// acceptOnTheWire reports whether the inference of an inline offer may start
// from the input it carried: the stored accept was written to the Builder's
// stream by this process (Flush) and the accept deadline has not passed. It
// is false when there is no binding, the accept expired before it could be
// written, or the write took the node past the deadline; the caller then
// starts nothing and asks for the input like an offer without inline input,
// which the Builder serves only if it took the accept. A Builder that
// received the accept too late answers it with a revoke (HandleRevoke), which
// stops an inference started here and returns the lease.
func (d *Dispatcher) acceptOnTheWire(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord, deadline time.Time) bool {
	if err := d.cfg.Store.SyncWAL(ctx); err != nil {
		d.cfg.Logger.Warn("inline input not used: the dispatch writes could not be synced before the accept is sent",
			"builder", rec.Builder, "ticket", rec.TicketHash.String(), "err", err)
		return false
	}
	if !enq.Flush(ctx, rec.AcceptSeq) {
		d.cfg.Logger.Info("inline input not used: the accept is not on the stream; the input is requested after it",
			"builder", rec.Builder, "ticket", rec.TicketHash.String())
		return false
	}
	if !d.cfg.Now().Before(deadline) {
		d.cfg.Logger.Info("inline input not used: the accept deadline passed while the accept was being sent",
			"builder", rec.Builder, "ticket", rec.TicketHash.String())
		return false
	}
	return true
}

// requestInput signs and enqueues a DispatchInputRequestV1 bound to the
// stored accept. The nonce is the accept's: accepted work finishes under the
// key it was accepted with (issue #83).
func (d *Dispatcher) requestInput(ctx context.Context, enq DispatchEnqueuer, rec layout.DispatchRecord, expires time.Time) error {
	acc := &taskv1.DispatchAcceptV1{}
	if err := proto.Unmarshal(rec.Accept, acc); err != nil {
		return fmt.Errorf("stored accept: %w", err)
	}
	m := &nexusv1.DispatchInputRequestV1{
		TaskId: bytes.Clone(acc.GetTaskId()), DispatchTicketHash: bytes.Clone(acc.GetDispatchTicketHash()), Member: acc.GetMember(),
		ServiceAuthorizationNonce: acc.GetServiceAuthorizationNonce(), DispatchAcceptDigest: bytes.Clone(rec.AcceptDigest[:]),
	}
	if err := dispatchwire.SignInputRequest(ctx, m, d.cfg.Sign); err != nil {
		return builderclient.Retryable(err)
	}
	seq, err := enq.Enqueue(ctx, dispatchstream.Outgoing{Message: m, ExpiresAtUnixMilli: expires.UnixMilli()})
	if err != nil {
		return enqueueErr("input request", err)
	}
	now := d.cfg.Now().UnixMilli()
	if _, err := layout.UpdateDispatch(ctx, d.cfg.Store, rec.TicketHash, func(r *layout.DispatchRecord) error {
		r.InputRequestSeq, r.InputRequestedAtUnixMs = seq, now
		return nil
	}); err != nil {
		return builderclient.Retryable(fmt.Errorf("record input request: %w", err))
	}
	return nil
}

// checkTicketBound verifies a retained DispatchInputResponseV1,
// DispatchRevokeV1 or RecordResultNoticeV1 against the stored ticket it names
// (wire VerifyTicketBoundDispatchProof): its signed nonce may not be older
// than the ticket's, and a previous or revoked generation proves it only
// while max(order earliest_submit_height, ticket bound_change_height)
// precedes that key's cutoff. The session already checked the signature by
// the generation the nonce names; only these ticket-scoped rules are new
// here. A failed chain read is retryable; anything else is a permanent
// refusal of the message.
func (d *Dispatcher) checkTicketBound(ctx context.Context, rec layout.DispatchRecord, msg proto.Message) error {
	if len(rec.Ticket) == 0 {
		return fmt.Errorf("ticket %s has no stored ticket to bind %s to", rec.TicketHash, dispatchwire.Name(msg))
	}
	so := &taskv1.SignedOrderV2{}
	if err := proto.Unmarshal(rec.SignedOrder, so); err != nil {
		return fmt.Errorf("stored order of ticket %s: %w", rec.TicketHash, err)
	}
	height, err := d.chain.CommittedHeight(ctx)
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("committed height: %w", err))
	}
	key, err := d.chain.CurrentServiceKey(ctx, chainclient.ParticipantTypeBuilder, rec.Builder, height)
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("Builder %s service key: %w", rec.Builder, err))
	}
	keys, err := builderKeysOf(rec.Builder, key)
	if err != nil {
		return err
	}
	raw, err := dispatchwire.Raw(msg)
	if err != nil {
		return err
	}
	return dispatchwire.VerifyTicketBoundProof(d.cfg.ChainID, dispatchwire.Name(msg), raw, rec.Ticket, keys, so.GetOrder().GetEarliestSubmitHeight())
}

// verifyRetained runs checkTicketBound for a Builder message naming ticket,
// before the work lock is taken (its chain reads must not hold it). A ticket
// this node does not hold yet, or holds from another Builder, is left to the
// handler: there is no stored ticket to bind the message to.
func (d *Dispatcher) verifyRetained(ctx context.Context, ticket layout.StoredHash, builder string, msg proto.Message) error {
	rec, err := layout.GetDispatchRecord(ctx, d.cfg.Store, ticket)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return builderclient.Retryable(fmt.Errorf("read dispatch record: %w", err))
	}
	if rec.Builder != builder || len(rec.Ticket) == 0 {
		return nil
	}
	if err := d.checkTicketBound(ctx, rec, msg); err != nil {
		if builderclient.IsRetryable(err) {
			return err
		}
		return fmt.Errorf("%s for ticket %s from %s: %w", dispatchwire.Name(msg), ticket, builder, err)
	}
	return nil
}
