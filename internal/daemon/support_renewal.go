package daemon

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/v1verify"
)

// SupportRenewer keeps this node's declared model support fresh.
//
// Support freshness expires on a window the chain sets, and an expired support
// is not a degraded state: the handraise path refuses the node outright
// ("Keeper model support is stale"), so the node stops being offered work while
// looking healthy in every other respect. Until now the only thing that renewed
// it was an operator remembering to run `cortexctl daily-support`.
//
// It renews early rather than at expiry. The confirmation is a transaction: it
// has to be built, broadcast and included, and a node that starts trying in the
// last block of the window has one attempt and no room for a full mempool or a
// brief chain outage. Renewing at SupportRenewalThreshold of the window leaves
// the rest of it as retry budget.
type SupportRenewer struct {
	cfg SupportRenewerConfig
	// submittedAt is when the last successful submission was made while support
	// still reads stale; zero once the chain shows support fresh. Only Run's
	// goroutine touches it.
	submittedAt time.Time
	// withdrawnAt spaces the withdrawals of support for models this node
	// cannot judge, per model.
	withdrawnAt map[string]time.Time
	// overdueAt is when OnOverdue was last told, per model.
	overdueAt map[string]time.Time
	// failures counts the renewals that failed in a row; the next one waits until retryAt.
	failures int
	retryAt  time.Time
	// unreadAt is when a chain that cannot be read was last reported, zero while it can.
	unreadAt time.Time
	// nextCheck is when Run reads the chain for freshness again; zero means at
	// the next tick.
	nextCheck time.Time
}

// SupportConfirmer renews the declared support for one model. It is the same
// operation `cortexctl daily-support` performs, reached through the registry.
type SupportConfirmer interface {
	RenewDailySupport(ctx context.Context, modelID string) error
}

type SupportRenewerConfig struct {
	Identity  config.LocalIdentityConfig
	Keeper    KeeperIdentityReader
	Height    func(context.Context) (uint64, error)
	Confirmer SupportConfirmer
	// Interval is Run's tick. Freshness is read from the chain on every tick
	// while a renewal is near, pending or could not be decided, and every
	// CheckInterval otherwise; zero CheckInterval means every tick. Judge is
	// asked on every tick either way.
	Interval      time.Duration
	CheckInterval time.Duration
	// EpochLength converts a height into the epoch the committed-scope
	// freshness test is expressed in. Zero disables that branch, leaving the
	// height-window branch, which is the one a node without a committed scope
	// is judged by anyway.
	EpochLength uint64
	// ResubmitAfter spaces submissions while support still reads stale after a
	// successful one; zero means SupportResubmitInterval. Now is the clock, nil
	// meaning time.Now.
	ResubmitAfter time.Duration
	Now           func() time.Time
	// OnRenewal and OnFailure report what happened. Failures are reported
	// rather than returned: see Run.
	OnRenewal func(modelID string, remaining uint64)
	// OnOverdue reports, once per SupportOverdueReport, support that is still not renewed with
	// less than 1/SupportOverdueThreshold of its window left (remaining and window in blocks or
	// epochs, as the chain counts it). 0 left is expired: the chain has withdrawn the declaration
	// or is about to, and only the operator can declare the support again.
	OnOverdue func(modelID string, remaining uint64)
	OnFailure func(modelID string, err error)
	// Judge, when set, is asked before a model's support is renewed (a V1
	// Verifier, package C round 3 R1): nil means this node can judge the
	// model; an error wrapping v1verify.ErrNotJudgeable means it cannot, and
	// the model is neither renewed nor kept -- Withdraw is sent while the
	// chain still shows its support declared; any other error leaves the
	// model alone for this tick.
	Judge    func(ctx context.Context, modelID string) error
	Withdraw func(ctx context.Context, modelID string) error
	// OnWithdraw reports a withdrawal sent.
	OnWithdraw func(modelID string, reason error)
}

// SupportResubmitInterval is how long a successful submission is given to show
// on chain before the same confirmation is submitted again.
//
// A relayed confirmation succeeds when a Builder queues it, and the Builder
// flushes its batch on its own timer, so support keeps reading stale for a
// while afterwards. Without spacing the renewer would resubmit on every Keeper
// poll. Resubmitting at all is still needed: a Builder restart or a failed
// batch loses the entry, and the relay contract recovers by retrying the same
// material while it is valid.
const SupportResubmitInterval = 2 * time.Minute

// SupportWithdrawRetry spaces the tries of a withdrawal that failed.
const SupportWithdrawRetry = 15 * time.Second

// SupportRetryFirst is the wait after a renewal that failed; it doubles with every failure in a
// row, up to ResubmitAfter.
const SupportRetryFirst = 2 * time.Second

// SupportRenewalThreshold is the fraction of the freshness window that must
// remain for support to be left alone. Below it, renewal is attempted.
//
// A quarter rather than a half: renewing at half the window doubles the
// transaction rate for no benefit, and the chain charges for each one. A
// quarter of the current 180-epoch window is still tens of epochs of retry
// budget.
const SupportRenewalThreshold = 4

// SupportOverdueThreshold is the fraction of the window left at which a renewal that has not worked
// is reported as overdue: half of the retry budget is used.
const SupportOverdueThreshold = 2 * SupportRenewalThreshold

// SupportOverdueReport spaces the reports of one model's overdue renewal.
const SupportOverdueReport = 5 * time.Minute

// supportNearBlocks is how many blocks before a renewal is due Run goes back to
// checking on every tick, so that a renewal is sent as early as without
// CheckInterval. It is more blocks than the chain makes in a minute, the most
// config accepts for CheckInterval, at any block time above 0.2 s.
const supportNearBlocks = 300

func NewSupportRenewer(cfg SupportRenewerConfig) *SupportRenewer {
	if cfg.Keeper == nil || cfg.Confirmer == nil || cfg.Height == nil {
		return nil
	}
	if cfg.Interval <= 0 {
		cfg.Interval = time.Minute
	}
	if cfg.ResubmitAfter <= 0 {
		cfg.ResubmitAfter = SupportResubmitInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &SupportRenewer{cfg: cfg}
}

// Run renews on a timer until ctx ends.
//
// It never returns an error for a failed renewal, and that is deliberate rather
// than lax. cortexd runs its runners as a group in which one returning an error
// stops the whole runtime, so a renewer that propagated a transient chain
// failure would take the node down over something the next tick would have
// fixed. A renewal that keeps failing shows up as a repeated log line and then,
// eventually, as the stale-support refusal it was meant to prevent -- a visible
// degradation rather than an outage.
func (r *SupportRenewer) Run(ctx context.Context) error {
	if r == nil {
		return nil
	}
	ticker := time.NewTicker(r.cfg.Interval)
	defer ticker.Stop()
	for {
		r.tick(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

// tick is one round of Run: RunOnce when the freshness check is due, and only
// the Judge pass otherwise. A model the Judge refuses or cannot decide on makes
// the check due again at the next tick.
func (r *SupportRenewer) tick(ctx context.Context) {
	if r.cfg.Now().Before(r.nextCheck) {
		profiles, err := r.cfg.Identity.ModelProfiles()
		if err != nil || len(r.withdrawUnjudgeable(ctx, profiles)) > 0 {
			r.nextCheck = time.Time{}
		}
		return
	}
	r.nextCheck = time.Time{}
	if r.RunOnce(ctx) {
		r.nextCheck = r.cfg.Now().Add(r.cfg.CheckInterval)
	}
}

// RunOnce checks every configured profile and renews the ones running out. It
// reports whether the next check can wait: every profile was read, and none
// needs a renewal within supportNearBlocks.
func (r *SupportRenewer) RunOnce(ctx context.Context) (settled bool) {
	profiles, err := r.cfg.Identity.ModelProfiles()
	if err != nil || len(profiles) == 0 {
		return false
	}
	height, err := r.cfg.Height(ctx)
	if err != nil || height == 0 {
		r.reportUnread(profiles[0].ModelID, "height", err)
		return false
	}
	params, err := r.cfg.Keeper.Params(ctx)
	if err != nil {
		r.reportUnread(profiles[0].ModelID, "parameters", err)
		return false
	}
	r.unreadAt = time.Time{}
	window := params.DailySupportWindowBlocks.Uint64()
	if window == 0 {
		return false
	}
	settled = true
	skip := r.withdrawUnjudgeable(ctx, profiles)
	// One confirmation renews every configured profile, because Node keeps one
	// record per (epoch, operator) -- see dailySupportProfiles in cortexd. So
	// the first profile that needs renewing triggers it, and the rest are
	// covered by the same transaction; checking them all afterwards would only
	// produce redundant transactions.
	for _, profile := range profiles {
		if skip[profile.ModelID] {
			settled = false
			continue
		}
		remaining, whole, slack, needed, lapsed, err := r.remainingFreshness(ctx, profile.ModelID, profile.ProfileVersion, height, window)
		if err != nil {
			r.report(profile.ModelID, err)
			return false
		}
		if !needed {
			if lapsed {
				// The chain withdraws a declaration that expired; a daily confirmation does not
				// bring it back.
				r.reportOverdue(profile.ModelID, 0, 0, r.cfg.Now())
			} else {
				delete(r.overdueAt, profile.ModelID)
			}
			settled = settled && slack > supportNearBlocks
			continue
		}
		now := r.cfg.Now()
		r.reportOverdue(profile.ModelID, remaining, whole, now)
		if !r.submittedAt.IsZero() && now.Sub(r.submittedAt) < r.cfg.ResubmitAfter {
			// The last submission has not shown on chain yet.
			return false
		}
		if now.Before(r.retryAt) {
			return false
		}
		if err := r.cfg.Confirmer.RenewDailySupport(ctx, profile.ModelID); err != nil {
			r.retryAt = r.cfg.Now().Add(min(SupportRetryFirst<<min(r.failures, 10), r.cfg.ResubmitAfter))
			r.failures++
			r.report(profile.ModelID, fmt.Errorf("renew daily support: %w", err))
			return false
		}
		r.submittedAt, r.failures = now, 0
		if r.cfg.OnRenewal != nil {
			r.cfg.OnRenewal(profile.ModelID, remaining)
		}
		return false
	}
	r.submittedAt, r.failures, r.retryAt = time.Time{}, 0, time.Time{}
	return settled
}

// withdrawUnjudgeable asks Judge about every configured model and returns
// the models not to renew this tick: those this node cannot judge (support
// for them is withdrawn while the chain shows it declared) and those Judge
// could not decide.
func (r *SupportRenewer) withdrawUnjudgeable(ctx context.Context, profiles []config.ModelProfileRef) map[string]bool {
	skip := map[string]bool{}
	if r.cfg.Judge == nil {
		return skip
	}
	for _, profile := range profiles {
		model := profile.ModelID
		if _, seen := skip[model]; seen {
			continue
		}
		err := r.cfg.Judge(ctx, model)
		if err == nil {
			continue
		}
		skip[model] = true
		if !errors.Is(err, v1verify.ErrNotJudgeable) {
			r.report(model, fmt.Errorf("decide whether this node can judge the model: %w", err))
			continue
		}
		support, serr := r.cfg.Keeper.ModelSupport(ctx, r.cfg.Identity.OperatorAddress, model)
		if serr != nil {
			r.report(model, serr)
			continue
		}
		if !support.DeclaredSupport || r.cfg.Withdraw == nil {
			continue
		}
		now := r.cfg.Now()
		if at, ok := r.withdrawnAt[model]; ok && now.Sub(at) < r.cfg.ResubmitAfter {
			continue
		}
		if r.withdrawnAt == nil {
			r.withdrawnAt = map[string]time.Time{}
		}
		r.withdrawnAt[model] = now
		if werr := r.cfg.Withdraw(ctx, model); werr != nil {
			// A failed withdrawal (the workload not active yet, a refused
			// transaction) is tried again after SupportWithdrawRetry, not a
			// full ResubmitAfter: until it lands this node keeps being drawn.
			r.withdrawnAt[model] = now.Add(SupportWithdrawRetry - r.cfg.ResubmitAfter)
			r.report(model, fmt.Errorf("withdraw support for a model this node cannot judge (%v): %w", err, werr))
			continue
		}
		if r.cfg.OnWithdraw != nil {
			r.cfg.OnWithdraw(model, err)
		}
	}
	return skip
}

// remainingFreshness reports how much of the window is left and whether that is
// little enough to renew.
//
// The two branches mirror the handraise eligibility test exactly, and have to:
// a renewer using a different rule from the one that judges staleness would
// report support as fresh right up until the handraise that refuses it.
//
// whole is the window in the unit of left (blocks or epochs). slack is the blocks until a renewal is due; zero when it is due or this read
// cannot tell. lapsed reports a declaration the chain withdrew: there was support once.
func (r *SupportRenewer) remainingFreshness(ctx context.Context, modelID string, profileVersion uint32, height, window uint64) (left, whole, slack uint64, needed, lapsed bool, err error) {
	support, err := r.cfg.Keeper.ModelSupport(ctx, r.cfg.Identity.OperatorAddress, modelID)
	if err != nil {
		return 0, 0, 0, false, false, err
	}
	if !support.DeclaredSupport {
		// Never declared, or withdrawn. Renewal confirms an existing
		// declaration and is not the operation that creates one.
		return 0, 0, math.MaxUint64, false, support.LastRefreshHeight.Uint64() > 0 || support.SupportFreshUntilEpoch.Uint64() > 0, nil
	}
	if r.cfg.EpochLength > 0 && support.SupportFreshUntilEpoch.Uint64() > 0 {
		currentEpoch := height / r.cfg.EpochLength
		windowEpochs := window / r.cfg.EpochLength
		freshUntil := support.SupportFreshUntilEpoch.Uint64()
		if currentEpoch >= freshUntil {
			return 0, windowEpochs, 0, true, false, nil
		}
		remainingEpochs := freshUntil - currentEpoch
		if windowEpochs == 0 {
			return remainingEpochs, 0, 0, false, false, nil
		}
		if remainingEpochs*SupportRenewalThreshold <= windowEpochs {
			return remainingEpochs, windowEpochs, 0, true, false, nil
		}
		// The current epoch may be about to end.
		return remainingEpochs, windowEpochs, (remainingEpochs - windowEpochs/SupportRenewalThreshold - 1) * r.cfg.EpochLength, false, false, nil
	}
	last := support.LastRefreshHeight.Uint64()
	// A refresh height ahead of the tip is not a freshness question; it means
	// this read and the height came from different views of the chain. Leaving
	// it alone is right: the next tick reads a consistent pair.
	if last == 0 || last > height {
		return 0, 0, 0, false, false, nil
	}
	elapsed := height - last
	if elapsed >= window {
		return 0, window, 0, true, false, nil
	}
	remaining := window - elapsed
	if remaining*SupportRenewalThreshold <= window {
		return remaining, window, 0, true, false, nil
	}
	return remaining, window, remaining - window/SupportRenewalThreshold, false, false, nil
}

// reportOverdue tells OnOverdue when a renewal that is due has little of the window left.
func (r *SupportRenewer) reportOverdue(modelID string, remaining, whole uint64, now time.Time) {
	if r.cfg.OnOverdue == nil || remaining*SupportOverdueThreshold > whole {
		return
	}
	if at, ok := r.overdueAt[modelID]; ok && now.Sub(at) < SupportOverdueReport {
		return
	}
	if r.overdueAt == nil {
		r.overdueAt = map[string]time.Time{}
	}
	r.overdueAt[modelID] = now
	r.cfg.OnOverdue(modelID, remaining)
}

// reportUnread reports, once per SupportOverdueReport, that the chain cannot be read, so that
// nobody knows whether a renewal is due.
func (r *SupportRenewer) reportUnread(modelID, what string, err error) {
	now := r.cfg.Now()
	if !r.unreadAt.IsZero() && now.Sub(r.unreadAt) < SupportOverdueReport {
		return
	}
	r.unreadAt = now
	if err == nil {
		err = errors.New("the chain node answers none")
	}
	r.report(modelID, fmt.Errorf("read the chain's %s to decide on a renewal: %w", what, err))
}

func (r *SupportRenewer) report(modelID string, err error) {
	if r.cfg.OnFailure != nil {
		r.cfg.OnFailure(modelID, err)
	}
}
