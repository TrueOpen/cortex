package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/dispatchstream"
	"github.com/TrueOpen/cortex/internal/dispatchwire"
	"github.com/TrueOpen/cortex/internal/handraise"
	"github.com/TrueOpen/cortex/internal/modelservice"
	"github.com/TrueOpen/cortex/internal/store"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// standingHandraiseSchemaVersion is StandingHandraiseV1.schema_version, as in
// wire's task_v1_standinghandraisev1 vector.
const standingHandraiseSchemaVersion = 1

// HandraiseEnqueuer is the part of dispatchstream.Session the standing
// handraise uses: one per configured Builder.
type HandraiseEnqueuer interface {
	Enqueue(context.Context, dispatchstream.Outgoing) (uint64, error)
}

// StandingHandraiseConfig configures the standing handraise (CD §4.2.0).
type StandingHandraiseConfig struct {
	ChainID         string
	Operator        string                   // this Cortex operator
	Profiles        []config.ModelProfileRef // local_identity.supported_model_profiles
	MinPriceBid     map[string]uint64        // dispatch.min_price_bid (H4)
	Heartbeat       time.Duration            // dispatch.handraise.heartbeat_ms
	TTL             time.Duration            // dispatch.handraise.ttl_ms
	MinChange       time.Duration            // dispatch.handraise.min_change_interval_ms
	RetentionBlocks uint64                   // dispatch.evidence_retention_blocks
	RootHistory     int                      // dispatch.handraise.root_history; default 64
	EvalEvery       time.Duration            // default 500ms
	PruneEvery      time.Duration            // default 10m
	Chain           HandraiseChainView
	Local           HandraiseLocal
	Sign            dispatchwire.DigestSigner
	Store           *store.Store
	Builders        map[string]HandraiseEnqueuer
	// ShrinkMargin overrides the margin added to half of MinChange for the
	// Builder gap (builderGap); zero means shrinkMarginFor(MinChange).
	ShrinkMargin time.Duration
	// Retiring names Builders being removed (CD §15.3): each gets one
	// withdrawal (zero free slots, no profiles) and then silence.
	Retiring map[string]bool
	Now      func() time.Time
	Logger   *slog.Logger
	// Alert receives operator alerts in addition to the log line; optional.
	Alert func(HandraiseAlert)

	// Anchor probes the local engine for ADR-0040 anchor commitments. A
	// Profile requiring WORKER_ANCHOR_OPENING is offered only when it reports
	// a capable engine; nil means never.
	Anchor modelservice.AnchorCommitProber
	// AnchorAdmission is the anchor sidecar's admission signal: while it
	// refuses, a Profile requiring WORKER_ANCHOR_OPENING is left out. Nil
	// means no gate.
	AnchorAdmission *AnchorAdmission
	// ChainPause is the chain's pause of dispatch to this Worker: while it is
	// set every Builder's handraise is withdrawn, with ChainPausedReason. Nil
	// means the chain is not asked.
	ChainPause *ChainPause
	// AuditOnly is a node with no model service: its standing handraise
	// offers no Profile and no slot to any Builder.
	AuditOnly bool
	// Diffusion serves image and video profiles; nil leaves every such
	// Profile out.
	Diffusion      *DiffusionWorker
	CapabilityGate *handraise.NodeCapabilityGate
	ProfileSpecs   map[string]handraise.ProfileSpec
	// AuditMaterial is the V1 audit material plane switch: on, a Profile
	// whose audit material this node cannot build is left out (C4 N3).
	AuditMaterial bool
	// FactsMaxAgeBlocks is dispatch.handraise.chain_facts_max_age_blocks: a
	// pass that only holds or shrinks the offer reuses chain facts up to this
	// many blocks old; 0 or 1 reads them at every new height (as before).
	FactsMaxAgeBlocks uint64
}

// StandingHandraiser keeps one current StandingHandraiseV1 per Builder and
// verifies and retains the handraise roots Builders return.
type StandingHandraiser struct {
	cfg         StandingHandraiseConfig
	gates       *handraiseGates
	db          handraiseStore
	builders    []string // sorted
	wake        chan struct{}
	passTimeout time.Duration
	// clock is guarded by clockMu (a full pass observes heights, a send
	// reads the interval); pruneFrom and pruneMore are touched only by Run's
	// goroutine.
	clock     blockClock
	pruneFrom []byte // where the next prune batch resumes
	pruneMore bool   // the last batch was full
	// evalMu runs one evaluation at a time.
	evalMu sync.Mutex
	// sendMu covers the decision and send half of a pass and the fast
	// shrink, so local inputs are read right before what they decide is
	// signed, and the chain reads of a full pass never hold up a shrink.
	sendMu sync.Mutex
	// clockMu guards clock and lastHeight, which a full pass writes and the
	// fast shrink reads.
	clockMu    sync.Mutex
	lastHeight uint64
	shrinkWake chan struct{}
	// shrinkSkip holds the Builders the next ShrinkSoon leaves out (guarded
	// by clockMu): each just offered the slot that was taken, so it is not
	// offering it again, and a handraise reaching it then would sit ahead of
	// the offer's input read on its stream.
	shrinkSkip map[string]bool

	mu      sync.Mutex
	current map[string]*CurrentHandraise
	// gen counts resend requests (restart, Rebound); sentGen is the gen the
	// last successful enqueue was decided under. A resend is pending while
	// they differ, so a Rebound landing during a send is never lost.
	gen, sentGen map[string]uint64
	// unsent marks a Builder whose last record may not be in its outbox: its
	// enqueue failed, or this process restarted after persisting it. A
	// withdrawal is retried while it is set; a Rebound alone does not set it,
	// because the outbox replays what it holds (Q3: one withdrawal).
	unsent map[string]bool
	// boundAt is when each Builder's stream last bound (Rebound). The outbox
	// replays every unacked handraise as a stream binds, so for the Builder
	// gap a binding counts as a send (gapStart).
	boundAt   map[string]time.Time
	backoff   map[string]*enqueueBackoff
	admission map[string]HeldRoot
}

// enqueueBackoff spaces out retries after failed enqueues: every attempt
// persists a send-log entry and burns a nonce.
type enqueueBackoff struct {
	wait     time.Duration
	retryAt  time.Time
	failures int
	loggedAt time.Time
}

// errHandraiseEnqueue marks an enqueue failure; the backoff logs those itself.
var errHandraiseEnqueue = errors.New("enqueue standing handraise")

// NewStandingHandraiser reloads what was last signed for each Builder, so
// heights and nonces continue, marks every Builder for a resend (restart
// recovery ends with a fresh handraise to each, CD §7.3 step 6), and seeds
// each Builder's admission view from its newest retained root.
//
// Each Session's Config.OnBound must call Rebound, and the handraiser needs
// the Sessions as enqueuers, so the Sessions are built first with a
// late-bound OnBound (dispatchRouter.onBound loads the handraiser from an
// atomic.Pointer) and NewDispatchPlane binds the result.
func NewStandingHandraiser(ctx context.Context, cfg StandingHandraiseConfig) (*StandingHandraiser, error) {
	var missing []string
	for name, absent := range map[string]bool{
		"ChainID": cfg.ChainID == "", "Operator": cfg.Operator == "", "Chain": cfg.Chain == nil,
		"Local": cfg.Local == nil, "Sign": cfg.Sign == nil, "Store": cfg.Store == nil,
		"Builders": len(cfg.Builders) == 0, "Heartbeat": cfg.Heartbeat <= 0, "TTL": cfg.TTL <= 0,
		"MinChange": cfg.MinChange <= 0, "RetentionBlocks": cfg.RetentionBlocks == 0,
	} {
		if absent {
			missing = append(missing, name)
		}
	}
	for b, e := range cfg.Builders {
		if e == nil {
			missing = append(missing, "Builders["+b+"]")
		}
	}
	if len(missing) > 0 {
		slices.Sort(missing)
		return nil, fmt.Errorf("standing handraise: config missing %s", strings.Join(missing, ", "))
	}
	if cfg.Heartbeat >= cfg.TTL {
		return nil, fmt.Errorf("standing handraise: heartbeat %v must be below ttl %v", cfg.Heartbeat, cfg.TTL)
	}
	if cfg.RootHistory <= 0 {
		cfg.RootHistory = config.DefaultHandraiseRootHistory
	}
	if cfg.EvalEvery <= 0 {
		cfg.EvalEvery = 500 * time.Millisecond
	}
	if cfg.PruneEvery <= 0 {
		cfg.PruneEvery = 10 * time.Minute
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	cfg.Logger = cfg.Logger.With("component", "standing_handraise")
	gates, err := newHandraiseGates(cfg.Operator, cfg.Chain, cfg.Local, cfg.Profiles, cfg.MinPriceBid, cfg.Logger)
	if err != nil {
		return nil, err
	}
	gates.anchor, gates.admission, gates.diffusion = cfg.Anchor, cfg.AnchorAdmission, cfg.Diffusion
	gates.capGate, gates.profileSpecs, gates.auditMaterial = cfg.CapabilityGate, cfg.ProfileSpecs, cfg.AuditMaterial
	gates.factsMaxAge = cfg.FactsMaxAgeBlocks
	h := &StandingHandraiser{
		cfg: cfg, gates: gates, db: handraiseStore{st: cfg.Store},
		builders: slices.Sorted(maps.Keys(cfg.Builders)), wake: make(chan struct{}, 1), shrinkWake: make(chan struct{}, 1),
		// A pass must end well inside a handraise's lifetime.
		passTimeout: max(cfg.TTL/4, time.Second),
		clock:       blockClock{maxAge: 4 * cfg.TTL},
		current:     map[string]*CurrentHandraise{}, gen: map[string]uint64{}, sentGen: map[string]uint64{},
		unsent: map[string]bool{}, boundAt: map[string]time.Time{}, backoff: map[string]*enqueueBackoff{}, admission: map[string]HeldRoot{},
	}
	var newest *CurrentHandraise
	var notAdmitted []HeldRoot
	for _, b := range h.builders {
		cur, err := h.db.loadCurrent(ctx, b)
		if err != nil {
			return nil, err
		}
		h.current[b], h.gen[b], h.unsent[b] = cur, 1, true
		if cur != nil && (newest == nil || cur.SentAtUnixMs > newest.SentAtUnixMs) {
			newest = cur
		}
		roots, err := h.db.latestRoots(ctx, b, 1)
		if err != nil {
			return nil, err
		}
		if len(roots) == 1 {
			h.admission[b] = roots[0]
			if !roots[0].Admitted {
				notAdmitted = append(notAdmitted, roots[0])
			}
		}
	}
	if newest != nil {
		h.clock.seed = time.Duration(newest.BlockIntervalMs) * time.Millisecond
	}
	// A crash may have come between storing a not-admitted root and its
	// alert; raising it again at start is the cheap way not to lose it.
	for _, r := range notAdmitted {
		h.alert(HandraiseAlert{Kind: AlertHandraiseNotAdmitted, Builder: r.Builder, Root: r})
	}
	return h, nil
}

// Notify wakes an evaluation now; call it when free slots, profiles or drain
// change. It never blocks.
func (h *StandingHandraiser) Notify() {
	select {
	case h.wake <- struct{}{}:
	default:
	}
}

// Rebound requests a fresh handraise to builder. It is the
// dispatchstream.Config.OnBound of that Builder's session (through
// dispatchRouter.onBound). A new
// binding also ends any enqueue backoff: the next attempt goes out at once,
// but no sooner than the Builder gap after the binding, behind the outbox's
// replay (gapStart).
func (h *StandingHandraiser) Rebound(builder string) {
	now := h.cfg.Now()
	h.mu.Lock()
	if _, ok := h.gen[builder]; ok {
		h.gen[builder]++
		h.boundAt[builder] = now
		if bo := h.backoff[builder]; bo != nil {
			bo.retryAt = time.Time{}
		}
	}
	h.mu.Unlock()
	h.Notify()
}

// Current returns the last handraise this node signed for builder.
func (h *StandingHandraiser) Current(builder string) (CurrentHandraise, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c := h.current[builder]; c != nil {
		return *c, true
	}
	return CurrentHandraise{}, false
}

// Run evaluates every EvalEvery and on Notify/Rebound, and prunes expired
// handraise evidence one batch per PruneEvery tick (and one more per
// evaluation tick while batches come back full), until ctx ends.
func (h *StandingHandraiser) Run(ctx context.Context) error {
	shrinkCtx, stopShrinks := context.WithCancel(ctx)
	shrinksDone := make(chan struct{})
	go func() {
		defer close(shrinksDone)
		h.runShrinks(shrinkCtx)
	}()
	defer func() {
		stopShrinks()
		<-shrinksDone
	}()
	tick := time.NewTicker(h.cfg.EvalEvery)
	defer tick.Stop()
	prune := time.NewTicker(h.cfg.PruneEvery)
	defer prune.Stop()
	for {
		if err := loggable(h.refreshAll(ctx)); err != nil && ctx.Err() == nil {
			h.cfg.Logger.Warn("standing handraise pass failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			if h.pruneMore {
				h.pruneStep(ctx)
			}
		case <-h.wake:
		case <-prune.C:
			h.pruneStep(ctx)
		}
	}
}

// Refresh runs one evaluation now and returns once every handraise it
// decided is signed, persisted and enqueued. The Dispatcher calls it before a
// capacity reject (CD §5.1 "容量变化先重签常驻举手再拒单"): the new handraise
// enters the same Builder outbox ahead of the reject. Only errors that bear
// on builder are returned, and a builder whose enqueue is backing off cannot
// be refreshed: its newest handraise may not be in its outbox.
func (h *StandingHandraiser) Refresh(ctx context.Context, builder string) error {
	if err := errorsFor(h.refreshAll(ctx), builder); err != nil {
		return err
	}
	h.mu.Lock()
	bo := h.backoff[builder]
	h.mu.Unlock()
	if bo != nil {
		return fmt.Errorf("standing handraise to %s: enqueue backing off after %d failures", builder, bo.failures)
	}
	return nil
}

// refreshAll is one evaluation for every Builder.
func (h *StandingHandraiser) refreshAll(ctx context.Context) error {
	h.evalMu.Lock()
	defer h.evalMu.Unlock()
	return h.evaluate(ctx)
}

// handraiseBuilderError is one Builder's failure within a pass.
type handraiseBuilderError struct {
	builder string
	err     error
}

func (e *handraiseBuilderError) Error() string { return "Builder " + e.builder + ": " + e.err.Error() }
func (e *handraiseBuilderError) Unwrap() error { return e.err }

// errorsFor keeps the parts of a pass's error that are builder's own or
// concern every Builder.
func errorsFor(err error, builder string) error {
	if err == nil {
		return nil
	}
	parts := []error{err}
	if joined, ok := err.(interface{ Unwrap() []error }); ok {
		parts = joined.Unwrap()
	}
	var keep []error
	for _, e := range parts {
		var be *handraiseBuilderError
		if errors.As(e, &be) && be.builder != builder {
			continue
		}
		keep = append(keep, e)
	}
	return errors.Join(keep...)
}

// loggable drops the enqueue failures the backoff already logs.
func loggable(err error) error {
	if err == nil {
		return nil
	}
	joined, ok := err.(interface{ Unwrap() []error })
	if !ok {
		if errors.Is(err, errHandraiseEnqueue) {
			return nil
		}
		return err
	}
	var keep []error
	for _, e := range joined.Unwrap() {
		if !errors.Is(e, errHandraiseEnqueue) {
			keep = append(keep, e)
		}
	}
	return errors.Join(keep...)
}

func (h *StandingHandraiser) pruneStep(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, h.passTimeout)
	defer cancel()
	height, err := h.cfg.Chain.CommittedHeight(ctx)
	if err == nil {
		h.pruneFrom, err = h.db.pruneBatch(ctx, height, h.pruneFrom)
	}
	h.pruneMore = err == nil && h.pruneFrom != nil
	if err != nil {
		h.pruneFrom = nil
		if ctx.Err() == nil {
			h.cfg.Logger.Warn("prune handraise evidence", "err", err)
		}
	}
}

// evaluate is one pass: read the height, run the gates once, decide and send
// per Builder.
func (h *StandingHandraiser) evaluate(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, h.passTimeout)
	defer cancel()
	height, err := h.cfg.Chain.CommittedHeight(ctx)
	if err != nil {
		// Nothing is sent; what was sent expires by height (CD §4.2.0).
		return fmt.Errorf("standing handraise: committed height: %w", err)
	}
	h.observeHeight(height, h.cfg.Now())
	paused := h.cfg.ChainPause.Refusal(ctx)
	if !h.gates.local.WorkloadReady(ctx) {
		return h.decideAndSend(ctx, height, nil, true, paused)
	}
	// Chain facts a few blocks old serve a pass that only holds or shrinks
	// the offer; anything that offers more, or keeps an offer alive longer,
	// is decided again on facts read at this height.
	f, fresh := h.gates.reusableFacts(ctx, height)
	err = h.decideAndSend(ctx, height, f, fresh, paused)
	if !errors.Is(err, errNeedFreshFacts) {
		return err
	}
	return errors.Join(withoutNeedFresh(err), h.decideAndSend(ctx, height, h.gates.readFacts(ctx, height), true, paused))
}

// withoutNeedFresh is err without errNeedFreshFacts.
func withoutNeedFresh(err error) error {
	if errors.Is(err, errNeedFreshFacts) && !isJoined(err) {
		return nil
	}
	j, ok := err.(interface{ Unwrap() []error })
	if !ok {
		return err
	}
	var rest []error
	for _, e := range j.Unwrap() {
		if !errors.Is(e, errNeedFreshFacts) {
			rest = append(rest, e)
		}
	}
	return errors.Join(rest...)
}

func isJoined(err error) bool {
	_, ok := err.(interface{ Unwrap() []error })
	return ok
}

// errNeedFreshFacts stops a pass decided on reused chain facts that would
// send something they may not stand for; the pass is decided again on facts
// read at its height.
var errNeedFreshFacts = errors.New("standing handraise: the decision needs chain facts read at this height")

// observeHeight feeds the block clock and remembers the newest height seen.
func (h *StandingHandraiser) observeHeight(height uint64, now time.Time) {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	h.clock.observe(height, now)
	h.lastHeight = max(h.lastHeight, height)
}

func (h *StandingHandraiser) clockState() (height uint64, known bool) {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	_, known = h.clock.interval()
	return h.lastHeight, known
}

// decideAndSend is the decision and send half of a pass, under sendMu: the
// local inputs (free slots above all) are read here, right before the
// handraises are signed, so a slot taken while the chain was read is never
// offered. f nil means the workload is not ready (H1). With fresh false, a
// decision other than holding, shrinking or withdrawing returns
// errNeedFreshFacts before anything is sent for that Builder.
func (h *StandingHandraiser) decideAndSend(ctx context.Context, height uint64, f *chainFacts, fresh bool, paused error) error {
	h.sendMu.Lock()
	defer h.sendMu.Unlock()
	_, known := h.clockState()
	var g gateResult
	if f == nil {
		g = gateResult{why: "H1: workload not ready"}
	} else {
		g = h.gates.evaluateWith(ctx, f, height, known)
	}
	now := h.cfg.Now()
	tm := h.timing()
	var errs []error
	needFresh := false
	for _, b := range h.builders {
		h.mu.Lock()
		last, gen, sentGen, unsent, bo := h.current[b], h.gen[b], h.sentGen[b], h.unsent[b], h.backoff[b]
		gapLast := gapStart(last, h.boundAt[b])
		h.mu.Unlock()
		if bo != nil && now.Before(bo.retryAt) {
			continue
		}
		var prev *handraiseState
		if last != nil && !last.Withdrawn {
			prev = &last.State
		}
		want, canWithdraw, why := g.offer(prev)
		if h.cfg.Retiring[b] {
			want, canWithdraw, why = nil, true, "Builder is being removed (dispatch.retiring_builders)"
		}
		if paused != nil {
			want, canWithdraw, why = nil, true, paused.Error()
		}
		if h.cfg.AuditOnly {
			want, canWithdraw, why = nil, true, AuditOnlyReason
		}
		if want != nil {
			if err := h.gates.builderAt(ctx, f, height, b); err != nil {
				want, canWithdraw, why = nil, false, err.Error()
			}
		}
		act, reason := decideHandraise(now, height, gapLast, want, canWithdraw, gen != sentGen, tm)
		if act == handraiseNone && want == nil && canWithdraw && unsent && last != nil && last.Withdrawn && height <= last.ExpiryHeight {
			act, reason = handraiseWithdraw, "withdraw again: the last one may not be enqueued"
		}
		// The drain withdrawal is in the Builder's outbox: follow it, once, with
		// the same handraise at a lifetime of drainLapse (see drainLapse).
		var lapseOf uint64
		if act == handraiseNone && want == nil && canWithdraw && !unsent && lapsesNext(now, height, last, g, tm) {
			act, reason, lapseOf = handraiseWithdraw, "withdraw: lapse", last.ExpiryHeight
		}
		var st handraiseState
		switch act {
		case handraiseSend:
			st = *want
			if !fresh && (last == nil || last.Withdrawn || reason != "shrink" || !st.dominatedBy(last.State)) {
				needFresh = true
				continue
			}
		case handraiseWithdraw:
			st = handraiseState{Member: last.State.Member, AuthNonce: last.State.AuthNonce}
			if drained, ok := g.drainWithdrawal(last.State); ok {
				st = drained
			}
			if g.authKnown {
				st.AuthNonce = g.authNonce
			}
			reason += ": " + why
		default:
			if why != "" {
				h.cfg.Logger.Debug("standing handraise held", "builder", b, "why", why)
			}
			if act == handraiseDefer && gapLast != nil {
				// A shrink, withdrawal or resend held for the Builder gap is due at its end,
				// not at the next tick (EvalEvery) or Notify.
				if due := gapLast.sentAt().Add(builderGap(tm)).Sub(now); due > 0 && due <= builderGap(tm) {
					time.AfterFunc(due, h.Notify)
				}
			}
			continue
		}
		// A shrink decided on reused facts takes away in time too: it keeps
		// the expiry of the handraise it replaces, so the offer never lives
		// longer than facts read at a height said it may (staleFactsExpiry).
		var expiryCap uint64
		if act == handraiseSend && !fresh {
			expiryCap = last.ExpiryHeight
		}
		if err := h.send(ctx, b, height, now, st, act == handraiseWithdraw, lapseOf, expiryCap, last, reason, gen); err != nil {
			errs = append(errs, &handraiseBuilderError{builder: b, err: err})
		}
	}
	if needFresh {
		errs = append(errs, errNeedFreshFacts)
	}
	return errors.Join(errs...)
}

// minShrinkMargin is the least margin added to half of min_change_interval
// before a handraise may follow the last one: a Builder refuses a handraise
// that arrives within half the interval of the one before (nexus
// handraise.Registry), and the refused handraise would leave it offering a
// slot this node no longer has.
const minShrinkMargin = 50 * time.Millisecond

// shrinkMarginFor is the margin for a minimum change interval: a quarter of
// it, at least minShrinkMargin. The margin covers the difference between when
// two handraises leave this node and when they reach the Builder: the second
// can arrive early relative to the first when the first waited behind other
// frames on the stream (a large output upload) or in the Builder's reader.
// 50 ms alone left handraises sent 300 ms apart arriving under the Builder's
// 250 ms on the testnet lab (min_change_interval 500 ms) about once per 15
// orders under load; a quarter of the interval gives 125 ms there.
func shrinkMarginFor(minChange time.Duration) time.Duration {
	return max(minShrinkMargin, minChange/4)
}

// timing is the configured handraise timing.
func (h *StandingHandraiser) timing() handraiseTiming {
	return handraiseTiming{Heartbeat: h.cfg.Heartbeat, MinChange: h.cfg.MinChange, Margin: h.cfg.ShrinkMargin}
}

// ShrinkSoon asks for a fast shrink (see shrinkNow) without waiting for it:
// the Dispatcher calls it the moment a lease takes a slot for an offer from
// offering, before the order's input is read and checked, so the other
// Builders stop offering that slot at once rather than after the next full
// pass. offering itself is left out: it is waiting on this node's answer, and
// its handraise follows the accept as before. It never blocks.
func (h *StandingHandraiser) ShrinkSoon(offering string) {
	h.clockMu.Lock()
	if h.shrinkSkip == nil {
		h.shrinkSkip = map[string]bool{}
	}
	h.shrinkSkip[offering] = true
	h.clockMu.Unlock()
	select {
	case h.shrinkWake <- struct{}{}:
	default:
	}
}

// runShrinks serves ShrinkSoon until ctx ends.
func (h *StandingHandraiser) runShrinks(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-h.shrinkWake:
		}
		h.clockMu.Lock()
		skip := h.shrinkSkip
		h.shrinkSkip = nil
		h.clockMu.Unlock()
		targets := slices.DeleteFunc(slices.Clone(h.builders), func(b string) bool { return skip[b] })
		if len(targets) == 0 {
			continue
		}
		if _, err := h.shrinkNow(ctx, targets); err != nil && ctx.Err() == nil {
			h.cfg.Logger.Debug("standing handraise fast shrink failed", "err", loggable(err))
		}
	}
}

// RefreshCapacity re-signs builder's handraise before a capacity reject (CD
// §5.1), as Refresh does, but from the chain facts already held when the
// change only takes away (fewer free slots, fewer Profiles): no chain read,
// and no wait for a full pass that is reading the chain. The reject is sent
// under the Dispatcher's work lock, so a Refresh there held every other
// offer for as long as the chain reads took (2.8 s on the testnet). When the
// fast path cannot decide (no facts yet, or the change is not a shrink), it
// falls back to Refresh.
func (h *StandingHandraiser) RefreshCapacity(ctx context.Context, builder string) error {
	if _, ok := h.cfg.Builders[builder]; !ok {
		return h.Refresh(ctx, builder)
	}
	done, err := h.shrinkNow(ctx, []string{builder})
	if err == nil && done[builder] {
		return nil
	}
	return h.Refresh(ctx, builder)
}

// shrinkNow is the fast shrink: for each of targets whose live handraise offers more than the node can now serve, it signs one
// that offers less, from the newest chain facts held and the local inputs,
// without reading the chain. It only ever takes away: a handraise that would
// add a slot or a Profile, change the member or the key binding, reopen,
// withdraw, or keep an offer alive is left to the full pass. done reports the
// Builders whose newest handraise now matches the local capacity.
func (h *StandingHandraiser) shrinkNow(ctx context.Context, targets []string) (done map[string]bool, err error) {
	f := h.gates.lastFacts()
	if f == nil {
		return nil, nil
	}
	// A Builder refuses a re-sign that arrives within half the minimum
	// change interval of the last, and this node never learns of the refusal:
	// current would then record a handraise the Builder does not hold, and the
	// next capacity refresh would find nothing to change while the Builder
	// still counts the slot. So the gap is waited out outside the lock and
	// checked again under it, where no other send can come in between: a
	// handraise sent meanwhile (a full pass, another fast shrink) is waited
	// out again, up to shrinkGapRetries times, and a Builder still inside the
	// gap after that is left to the full pass (not done).
	for attempt := 0; ; attempt++ {
		if wait := h.shrinkGapWait(targets, h.cfg.Now()); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return nil, ctx.Err()
			case <-t.C:
			}
		}
		h.sendMu.Lock()
		if attempt >= shrinkGapRetries || h.shrinkGapWait(targets, h.cfg.Now()) <= 0 {
			break
		}
		h.sendMu.Unlock()
	}
	defer h.sendMu.Unlock()
	f = h.gates.lastFacts() // the newest, now that the lock is held
	height, known := h.clockState()
	height = max(height, f.height)
	g := h.gates.evaluateWith(ctx, f, height, known)
	now := h.cfg.Now()
	gap := builderGap(h.timing())
	done = map[string]bool{}
	var errs []error
	for _, b := range targets {
		if h.cfg.Retiring[b] || h.cfg.AuditOnly {
			continue
		}
		h.mu.Lock()
		last, sentGen, bo := h.current[b], h.sentGen[b], h.backoff[b]
		gapLast := gapStart(last, h.boundAt[b])
		h.mu.Unlock()
		if last == nil || last.Withdrawn || height > last.ExpiryHeight || (bo != nil && now.Before(bo.retryAt)) {
			continue
		}
		inGap := now.Before(gapLast.sentAt().Add(gap))
		want, _, _ := g.offer(&last.State)
		if want == nil {
			continue
		}
		if want.equal(last.State) {
			done[b] = true
			continue
		}
		if !want.dominatedBy(last.State) || inGap {
			continue
		}
		// Facts behind the height: the shrink keeps the expiry it replaces.
		var expiryCap uint64
		if f.height < height {
			expiryCap = last.ExpiryHeight
		}
		// sentGen: a resend still pending stays pending for the full pass.
		if err := h.send(ctx, b, height, now, *want, false, 0, expiryCap, last, "shrink (fast)", sentGen); err != nil {
			errs = append(errs, &handraiseBuilderError{builder: b, err: err})
			continue
		}
		done[b] = true
	}
	return done, errors.Join(errs...)
}

// shrinkGapRetries bounds how often a fast shrink waits out the Builder gap
// again after a handraise was sent while it waited.
const shrinkGapRetries = 2

// shrinkGapWait is how long until every target's last handraise is half the
// minimum change interval (plus the margin) old; 0 when all are.
func (h *StandingHandraiser) shrinkGapWait(targets []string, now time.Time) time.Duration {
	gap := builderGap(h.timing())
	wait := time.Duration(0)
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, b := range targets {
		if cur := gapStart(h.current[b], h.boundAt[b]); cur != nil {
			wait = max(wait, cur.sentAt().Add(gap).Sub(now))
		}
	}
	return min(wait, gap)
}

// gapStart returns last as the Builder gap sees it: its send time moved to
// bound when the stream bound later. The outbox replays every unacked
// handraise the moment a stream binds, so a handraise following a binding
// within the gap would reach the Builder right behind that replay, where the
// Builder refuses it (re-signed faster than min_change_interval). Nothing
// else of last changes; nil stays nil.
func gapStart(last *CurrentHandraise, bound time.Time) *CurrentHandraise {
	if last == nil || bound.UnixMilli() <= last.SentAtUnixMs {
		return last
	}
	c := *last
	c.SentAtUnixMs = bound.UnixMilli()
	return &c
}

// drainLapse is the lifetime of the handraise that follows a drain withdrawal.
//
// The drain withdrawal (drainWithdrawal) takes the node out of a Builder's
// rosters at the next root, but the Builder holds it as a live standing
// handraise until it expires, a whole TTL later, and for that long counts the
// node among the Workers an order of its Profiles can reach: the model stays
// listed while every order for it is refused. A node whose slots are all
// taken signs the very same handraise (its Profiles, no free slot), so the
// Builder cannot tell the two apart by content and must not stop counting on
// it. What does differ is how long the handraise is meant to stand, and
// expiry_height says that: a Builder drops a handraise past its expiry_height
// when it signs its next root.
//
// So once the withdrawal went out the node signs it again with an
// expiry_height drainLapse ahead (at least one block). The withdrawal itself
// keeps the full TTL and is sent first, on its own: a Builder whose chain
// view is ahead of this node's by more than the short lifetime refuses the
// second handraise as already expired, and then still holds the first, as
// before. The two are min_change_interval apart, which a Builder demands of
// two handraises.
const drainLapse = 2 * time.Second

// lapsesNext reports whether last is a drain withdrawal still to be followed
// by its short-lived copy: the drain is still the stop, the withdrawal
// carried Profiles, it is min_change_interval old and has not expired.
func lapsesNext(now time.Time, height uint64, last *CurrentHandraise, g gateResult, tm handraiseTiming) bool {
	if last == nil || !last.Withdrawn || last.LapseOf != 0 || height > last.ExpiryHeight || now.Sub(last.sentAt()) < tm.MinChange {
		return false
	}
	_, ok := g.drainWithdrawal(last.State)
	return ok
}

// send signs, persists (current record + send log in one batch) and only then
// enqueues. A failed enqueue keeps the resend pending and backs off; the
// persisted nonce is never reused. gen is the resend generation the send was
// decided under. A non-zero lapseOf signs the copy of the drain withdrawal
// that expires at that height: its own lifetime is drainLapse instead of the
// configured TTL. A non-zero expiryCap is the latest expiry_height the
// handraise may carry (staleFactsExpiry).
//
// staleFactsExpiry: a handraise decided on chain facts not read at its height
// (a fast shrink, or a pass reusing facts under chain_facts_max_age_blocks)
// may stand on eligibility the node has since lost (jailed, bond slashed,
// member or support scope gone, service key or Builder VRF key rotated). It
// only takes away, so it is safe to send, but a fresh expiry would extend that
// eligibility by a whole TTL: it keeps the expiry of the handraise it replaces
// instead, and the offer is renewed ("expiring") on facts read at a height.
func (h *StandingHandraiser) send(ctx context.Context, builder string, height uint64, now time.Time, st handraiseState, withdrawn bool, lapseOf, expiryCap uint64, last *CurrentHandraise, reason string, gen uint64) error {
	issued, nonce := nextIssue(last, height)
	ttl := h.cfg.TTL
	if lapseOf != 0 {
		ttl = min(drainLapse, ttl)
	}
	h.clockMu.Lock()
	expiry, ok := h.clock.expiryHeight(issued, ttl)
	interval, _ := h.clock.interval()
	h.clockMu.Unlock()
	if !ok {
		return errors.New("block interval not observed yet")
	}
	if expiryCap != 0 {
		expiry = min(expiry, max(expiryCap, issued))
	}
	msg := st.message(h.cfg.ChainID, builder, issued, expiry, nonce)
	if err := dispatchwire.SignStandingHandraise(ctx, msg, h.cfg.Sign); err != nil {
		return err
	}
	digest, err := dispatchwire.Digest(msg)
	if err != nil {
		return err
	}
	raw, err := dispatchwire.Raw(msg)
	if err != nil {
		return err
	}
	// The send time is taken here, not at the start of the pass: a pass reads
	// the committed height and runs the gates first, which on a busy node
	// takes hundreds of milliseconds, and a send time from before that let the
	// next change leave well inside min_change_interval of this one, where a
	// Builder refuses it.
	sentAt := h.cfg.Now()
	cur := CurrentHandraise{
		IssuedHeight: issued, Nonce: nonce, ExpiryHeight: expiry, Digest: digest, State: st,
		Withdrawn: withdrawn, LapseOf: lapseOf, SentAtUnixMs: sentAt.UnixMilli(), BlockIntervalMs: interval.Milliseconds(),
	}
	sent := sentHandraise{IssuedHeight: issued, ExpiryHeight: expiry, Nonce: nonce, Raw: raw}
	if err := h.db.recordSend(ctx, builder, cur, sent, h.cfg.RetentionBlocks); err != nil {
		return fmt.Errorf("persist standing handraise: %w", err)
	}
	h.mu.Lock()
	h.current[builder] = &cur
	h.mu.Unlock()
	if _, err := h.cfg.Builders[builder].Enqueue(ctx, dispatchstream.Outgoing{Message: msg, ExpiryHeight: expiry}); err != nil {
		h.enqueueFailed(builder, now, err)
		return fmt.Errorf("%w: %w", errHandraiseEnqueue, err)
	}
	h.mu.Lock()
	h.sentGen[builder], h.unsent[builder] = gen, false
	bo := h.backoff[builder]
	delete(h.backoff, builder)
	h.mu.Unlock()
	if bo != nil {
		h.cfg.Logger.Info("standing handraise enqueue recovered", "builder", builder, "failures", bo.failures)
	}
	h.cfg.Logger.Debug("standing handraise sent", "builder", builder, "reason", reason, "issued_height", issued,
		"nonce", nonce, "expiry_height", expiry, "free_slots", st.FreeSlots, "profiles", len(st.Profiles), "withdrawn", withdrawn, "lapsing", lapseOf != 0)
	return nil
}

// enqueueFailed backs off 1s, doubling up to the heartbeat. It logs the first
// failure, then at most once per heartbeat.
func (h *StandingHandraiser) enqueueFailed(builder string, now time.Time, err error) {
	h.mu.Lock()
	h.unsent[builder] = true
	bo := h.backoff[builder]
	first := bo == nil
	if first {
		bo = &enqueueBackoff{}
		h.backoff[builder] = bo
	}
	bo.wait = min(max(2*bo.wait, time.Second), h.cfg.Heartbeat)
	bo.retryAt = now.Add(bo.wait)
	bo.failures++
	logIt := first || now.Sub(bo.loggedAt) >= h.cfg.Heartbeat
	if logIt {
		bo.loggedAt = now
	}
	failures, wait := bo.failures, bo.wait
	h.mu.Unlock()
	if logIt {
		h.cfg.Logger.Warn("standing handraise enqueue failed; backing off", "builder", builder,
			"failures", failures, "retry_in", wait, "err", err)
	}
}

func (s handraiseState) message(chainID, builder string, issued, expiry, nonce uint64) *taskv1.StandingHandraiseV1 {
	m := &taskv1.StandingHandraiseV1{
		SchemaVersion: standingHandraiseSchemaVersion, ChainId: chainID, BuilderAddress: builder,
		Member: &taskv1.CandidateMemberRefV1{
			CandidatePoolSnapshotId: append([]byte(nil), s.Member.SnapshotID[:]...),
			Slot:                    s.Member.Slot, SlotVersion: s.Member.SlotVersion, OperatorAddress: s.Member.Operator,
		},
		FreeSlotCount: s.FreeSlots, IssuedHeight: issued, ExpiryHeight: expiry,
		HandraiseNonce: nonce, ServiceAuthorizationNonce: s.AuthNonce,
	}
	for _, p := range s.Profiles {
		m.Profiles = append(m.Profiles, &taskv1.DispatchProfileV1{ModelId: append([]byte(nil), p.ModelID[:]...), ProfileVersion: p.Version})
	}
	return m
}
