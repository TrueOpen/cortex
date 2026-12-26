package daemon

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/store"
)

const (
	defaultKeeperRetryBackoff = time.Second
	// defaultKeeperMaxRetryBackoff is where a poller waiting out a chain outage
	// settles. It used to describe a state the poller could never reach: the
	// delay climbed 1, 2, 4, 8, 16 and the sixth consecutive failure ended the
	// process before the cap applied to anything.
	defaultKeeperMaxRetryBackoff = 30 * time.Second
)

// maxConsecutiveRepositions bounds how many times in a row the chain may tell
// this node its cursor is ahead. A deep reorg legitimately needs several; a chain
// that never settles must not keep a node polling forever without scanning.
const maxConsecutiveRepositions = 32

// WakeSource names what caused one scan to run. It is carried to the effect
// sink so a milestone can say whether this node learned of a chain fact by
// waiting for its own tick or by being told, which is the measurement that
// decides whether the poll interval is costing anything worth fixing.
type WakeSource string

const (
	// WakeStartup is the first scan after the poller starts.
	WakeStartup WakeSource = "startup"
	// WakeTick is the ordinary interval scan.
	WakeTick WakeSource = "tick"
	// WakeBlock is a scan the followed height asked for (ChainTip).
	WakeBlock WakeSource = "block"
	// WakeNotify is a scan a frame asked for, because the frame referred to
	// chain state this node has not scanned up to yet.
	// Reserved: the dispatch stream (S2+) wakes the poller.
	WakeNotify WakeSource = "notify"
)

// wakeSourceKey carries the WakeSource of the running scan to the effect sink.
// A context value rather than a sink parameter: the sink signature is the one
// seam between the poller and the task runner, and widening it would put a
// diagnostic field in the way of every caller and test that applies effects
// directly.
type wakeSourceKey struct{}

func withWakeSource(ctx context.Context, source WakeSource) context.Context {
	return context.WithValue(ctx, wakeSourceKey{}, source)
}

// WakeSourceFrom reports the scan that produced the effects being applied.
// Absent -- effects applied by a caller that is not the poller, which is every
// test that drives the runner directly -- reports false, and callers leave the
// field off their line rather than guessing a source.
func WakeSourceFrom(ctx context.Context) (WakeSource, bool) {
	source, ok := ctx.Value(wakeSourceKey{}).(WakeSource)
	return source, ok && source != ""
}

type KeeperPollerConfig struct {
	Interval    time.Duration
	MaxChainLag uint64
	EffectSink  func(context.Context, []ReconcilerEffect) error

	RetryBackoff         time.Duration
	MaxRetryBackoff      time.Duration
	OnRetryableFailure   func(attempt int, delay time.Duration, err error)
	ObserveChainProgress func(ChainProgress)

	// FastJoinLookback, when non-zero, lets a fresh store start its event
	// cursor this many blocks behind the committed tip instead of at genesis
	// (FastJoinCursor). ChainHeight reads that tip. Applied once, before the
	// first scan; a store that already holds anything is left as it is.
	FastJoinLookback uint64
	ChainHeight      func(context.Context) (uint64, error)
	OnFastJoin       func(FastJoinResult)
}

type ChainProgress struct {
	CursorHeight uint64
	ChainHeight  uint64
	// ReadableHeight is the highest height the scan was allowed to read, which
	// is the tip less keeper.read_behind_blocks. Zero means the scan did not
	// say, and the tip is used instead.
	ReadableHeight uint64
	Refusal        error
}

// Lag is how far this node is behind the chain for the purpose of the
// readiness gate, and it is measured against the height the scan may read,
// not the tip.
//
// Those differ by keeper.read_behind_blocks, and charging that difference to
// the node would be charging it for a rule it is obeying: a cursor that has
// consumed everything readable is caught up, however many blocks the chain
// has saved but not yet executed. Measured from the tip, a read-behind spends
// that many blocks of keeper.max_lag_blocks before a single real block of
// lag. KeeperEventsPage.Lag already measures it this way.
func (p ChainProgress) Lag() uint64 {
	ceiling := p.ReadableHeight
	if ceiling == 0 {
		ceiling = p.ChainHeight
	}
	return lagBehind(ceiling, p.CursorHeight)
}

type KeeperEventClient interface {
	// FinalizedEvents returns one explicitly bounded scan. A caller may advance
	// durable progress only when RangeComplete is true, NextPageToken is empty,
	// and the range reaches FinalizedHeight.
	FinalizedEvents(context.Context, chainclient.EventPosition) (chainclient.KeeperEventsPage, error)
}

type KeeperPoller struct {
	store      *store.Store
	keeper     KeeperEventClient
	reconciler *Reconciler
	cfg        KeeperPollerConfig
	// repositions counts consecutive cursor repositions. A reorg that keeps
	// retreating is real progress on every pass, so it must not spend the shared
	// poll retry budget; but it cannot be unlimited either, or a chain answering
	// with a new height forever would spin without ever scanning anything.
	repositions int
	// wake carries out-of-band scan requests. One slot: a second request that
	// arrives before the scan runs is already covered by the pending one, and
	// dropping it is what keeps a burst of frames from queueing a burst of
	// scans. Nothing here changes what a scan does or what it trusts -- a wake
	// only decides when the next one starts, so a wake that was wrong, repeated
	// or lost costs at most one early scan or one interval of patience.
	wake chan WakeSource
	// joined is set once the fast-join decision has been made for this run.
	joined bool
}

func NewKeeperPoller(db *store.Store, keeper KeeperEventClient, reconciler *Reconciler, cfg KeeperPollerConfig) *KeeperPoller {
	if cfg.Interval <= 0 {
		cfg.Interval = time.Second
	}
	if cfg.RetryBackoff <= 0 {
		cfg.RetryBackoff = defaultKeeperRetryBackoff
	}
	if cfg.MaxRetryBackoff <= 0 {
		cfg.MaxRetryBackoff = defaultKeeperMaxRetryBackoff
	}
	if cfg.MaxRetryBackoff < cfg.RetryBackoff {
		cfg.MaxRetryBackoff = cfg.RetryBackoff
	}
	return &KeeperPoller{store: db, keeper: keeper, reconciler: reconciler, cfg: cfg, wake: make(chan WakeSource, 1)}
}

// Wake asks for a scan now instead of at the next interval. It never blocks and
// never fails: a full slot means a scan is already pending, and a poller that is
// not running simply leaves the request in the slot for when it starts. Callers
// use it when they hold evidence that the chain has moved past this node's
// cursor -- a frame naming a task the local store does not know yet.
// Reserved: the dispatch stream (S2+) wakes the poller.
func (p *KeeperPoller) Wake(source WakeSource) {
	if p == nil || p.wake == nil || source == "" {
		return
	}
	select {
	case p.wake <- source:
	default:
	}
}

func (p *KeeperPoller) RunOnce(ctx context.Context) error {
	if p == nil || p.store == nil {
		return fmt.Errorf("keeper poller store is required")
	}
	if p.keeper == nil {
		return fmt.Errorf("keeper event client is required")
	}
	if p.reconciler == nil {
		return fmt.Errorf("keeper reconciler is required")
	}
	if !p.joined {
		if p.cfg.FastJoinLookback > 0 {
			result, err := FastJoinCursor(ctx, p.store, p.cfg.ChainHeight, p.cfg.FastJoinLookback)
			if err != nil {
				return err
			}
			if p.cfg.OnFastJoin != nil {
				p.cfg.OnFastJoin(result)
			}
		}
		p.joined = true
	}
	processedHeight, err := p.store.KeeperLastProcessedHeight(ctx)
	if err != nil {
		return err
	}
	page, err := p.keeper.FinalizedEvents(ctx, keeperPosition(processedHeight))
	if err != nil {
		var ahead *chainclient.CursorAheadOfChainError
		if errors.As(err, &ahead) {
			p.observeProgress(ChainProgress{CursorHeight: ahead.CursorHeight, ChainHeight: ahead.ChainHeight, Refusal: err})
			return p.recoverCursorAhead(ctx, ahead)
		}
		return err
	}
	// The chain answered without refusing the cursor, so any reorg has settled.
	p.repositions = 0
	p.observeProgress(ChainProgress{CursorHeight: processedHeight, ChainHeight: page.ChainHeight, ReadableHeight: page.ReadableHeight})

	if page.RangeStartHeight > processedHeight+1 {
		if err := p.recoverGap(ctx, processedHeight, page.RangeStartHeight-1); err != nil {
			return err
		}
		// Recovery advanced the cursor, so this page was computed against a
		// cursor that no longer exists. Applying it now is not merely redundant:
		// a recovery page overlapping this one leaves the cursor mid-range, and
		// validateKeeperEventsRange rejects a page that does not start at
		// processedHeight+1 with a permanent error - turning a filled gap into a
		// dead poller. Re-query on the next pass instead.
		return nil
	}

	return p.applyPage(ctx, page, processedHeight)
}

// recoverCursorAhead repositions the local cursor to the authoritative chain
// height when the cursor is ahead of the tip, which a chain reset can cause.
//
// The refusal is a claim from the chain about this node's own cursor, so it is
// checked before it is acted on. An unbounded reposition is a rewind by whatever
// number arrived - zero is a uint64 like any other, so "reposition to genesis"
// was an accepted answer, and rescanning from genesis is not a recovery.
func (p *KeeperPoller) recoverCursorAhead(ctx context.Context, ahead *chainclient.CursorAheadOfChainError) error {
	stored, err := p.store.KeeperLastProcessedHeight(ctx)
	if err != nil {
		return err
	}
	if ahead.CursorHeight != stored {
		return fmt.Errorf("refusing cursor reposition: refusal names cursor %d but the stored cursor is %d", ahead.CursorHeight, stored)
	}
	if ahead.ChainHeight == 0 || ahead.ChainHeight >= stored {
		return fmt.Errorf("refusing cursor reposition from %d to %d: not a regression this node can act on", stored, ahead.ChainHeight)
	}
	if err := p.store.SetKeeperLastProcessedHeight(ctx, ahead.ChainHeight); err != nil {
		return fmt.Errorf("reposition cursor to authoritative height %d: %w", ahead.ChainHeight, err)
	}
	p.observeProgress(ChainProgress{CursorHeight: ahead.ChainHeight, ChainHeight: ahead.ChainHeight})
	// A reposition is progress, not a failed poll, so it must not spend the poll
	// retry budget: a reorg whose tip keeps retreating repositions correctly on
	// every pass, and charging each one against MaxRetryAttempts would kill the
	// node for recovering exactly as intended. Count repositions separately and
	// fail only when the chain will not settle.
	p.repositions++
	if p.repositions > maxConsecutiveRepositions {
		return fmt.Errorf("cursor repositioned %d consecutive times, last to %d: the chain is not settling", p.repositions, ahead.ChainHeight)
	}
	return nil
}

// recoverGap asks the authoritative event source for the heights the local cursor
// has not consumed, and applies them.
//
// It never advances the cursor past a range it could not obtain. Reconciliation
// is event-driven - ReconcileFromKeeperQuery reaches Apply, which needs the events
// themselves - so there is no inventory query that can rebuild the affected
// responsibilities without them. That leaves exactly two safe answers, "wait" and
// "stop", and skipping is neither: the cursor would move past history nothing ever
// scanned, and the loss would be silent and permanent.
func (p *KeeperPoller) recoverGap(ctx context.Context, processedHeight, gapEnd uint64) error {
	gapPage, err := p.keeper.FinalizedEvents(ctx, keeperPosition(processedHeight))
	if err != nil {
		return fmt.Errorf("recover Keeper event gap %d-%d: %w", processedHeight+1, gapEnd, err)
	}
	if gapPage.FinalizedHeight <= processedHeight || gapPage.RangeStartHeight > processedHeight+1 {
		// Retryable so Run backs off and retries: an event source that is merely
		// lagging will fill this in. If it never does, MaxRetryAttempts turns the
		// wait into a named, bounded failure instead of a silent skip.
		return chainclient.Retryable(fmt.Errorf("Keeper event gap %d-%d is unfilled: source range starts at %d, finalized %d",
			processedHeight+1, gapEnd, gapPage.RangeStartHeight, gapPage.FinalizedHeight))
	}
	return p.applyPage(ctx, gapPage, processedHeight)
}

func (p *KeeperPoller) applyPage(ctx context.Context, page chainclient.KeeperEventsPage, processedHeight uint64) error {
	if err := validateKeeperEventsRange(page, processedHeight); err != nil {
		return err
	}

	finalizedHeight := page.FinalizedHeight
	if finalizedHeight <= processedHeight {
		return nil
	}

	blocks := make(map[uint64][]chainclient.KeeperEvent)
	heights := make([]uint64, 0)
	for _, event := range page.Events {
		if event.Height <= processedHeight {
			return fmt.Errorf("Keeper page replayed event height %d at or below processed height %d", event.Height, processedHeight)
		}
		if event.Height > finalizedHeight {
			return fmt.Errorf("Keeper event height %d exceeds finalized height %d", event.Height, finalizedHeight)
		}
		if event.Height < page.RangeStartHeight || event.Height > page.RangeEndHeight {
			return fmt.Errorf("Keeper event height %d is outside scanned range %d-%d", event.Height, page.RangeStartHeight, page.RangeEndHeight)
		}
		if _, exists := blocks[event.Height]; !exists {
			heights = append(heights, event.Height)
		}
		blocks[event.Height] = append(blocks[event.Height], event)
	}
	sort.Slice(heights, func(i, j int) bool { return heights[i] < heights[j] })

	// Each block's manager callback must durably finish before its height is
	// committed. If a callback partially applies and returns an error, the height
	// remains unchanged and the complete block is replayed; taskHash-keyed manager
	// operations make that replay safe.
	for _, height := range heights {
		p.reconciler.opts.ChainHeight = page.ChainHeight
		effects, err := p.reconciler.ReconcileFromKeeperQuery(ctx, blocks[height])
		if err != nil {
			return err
		}
		if len(effects) > 0 {
			if p.cfg.EffectSink == nil {
				return fmt.Errorf("Keeper block %d produced %d effects without a manager sink", height, len(effects))
			}
			if err := p.cfg.EffectSink(ctx, effects); err != nil {
				return fmt.Errorf("apply Keeper block %d effects: %w", height, err)
			}
		}
		if _, err := p.store.AdvanceKeeperLastProcessedHeight(ctx, height); err != nil {
			return err
		}
		processedHeight = height
	}

	// Any remaining scanned blocks were empty or projection-only. The event
	// client read through finalizedHeight, so it is safe to commit the range.
	if processedHeight < finalizedHeight {
		if _, err := p.store.AdvanceKeeperLastProcessedHeight(ctx, finalizedHeight); err != nil {
			return err
		}
		processedHeight = finalizedHeight
	}
	p.observeProgress(ChainProgress{CursorHeight: processedHeight, ChainHeight: page.ChainHeight, ReadableHeight: page.ReadableHeight})
	return nil
}

func (p *KeeperPoller) observeProgress(progress ChainProgress) {
	if p.cfg.ObserveChainProgress != nil {
		p.cfg.ObserveChainProgress(progress)
	}
}

func validateKeeperEventsRange(page chainclient.KeeperEventsPage, processedHeight uint64) error {
	if page.FinalizedHeight <= processedHeight {
		return nil
	}
	if !page.RangeComplete || page.NextPageToken != "" {
		return fmt.Errorf("Keeper finalized event range is incomplete (range %d-%d, continuation %q)", page.RangeStartHeight, page.RangeEndHeight, page.NextPageToken)
	}
	if page.RangeStartHeight == 0 || page.RangeEndHeight != page.FinalizedHeight || page.RangeStartHeight > page.RangeEndHeight {
		return fmt.Errorf("Keeper finalized event range %d-%d does not completely cover finalized height %d", page.RangeStartHeight, page.RangeEndHeight, page.FinalizedHeight)
	}
	if page.RangeStartHeight != processedHeight+1 {
		return fmt.Errorf("Keeper finalized event range starts at %d after processed height %d", page.RangeStartHeight, processedHeight)
	}
	if page.LastPosition != chainclient.BlockEndPosition(page.RangeEndHeight) {
		return fmt.Errorf("Keeper finalized event range ends at %d but last position is %v", page.RangeEndHeight, page.LastPosition)
	}
	return nil
}

func keeperPosition(height uint64) chainclient.EventPosition {
	if height == 0 {
		return chainclient.EventPosition{}
	}
	return chainclient.BlockEndPosition(height)
}

func lagBehind(chainHeight, consumedHeight uint64) uint64 {
	if chainHeight == 0 || consumedHeight >= chainHeight {
		return 0
	}
	return chainHeight - consumedHeight
}

func (p *KeeperPoller) Run(ctx context.Context) error {
	consecutiveFailures := 0
	source := WakeStartup
	for {
		if ctx.Err() != nil {
			return nil
		}
		delay := p.cfg.Interval
		if err := p.RunOnce(withWakeSource(ctx, source)); err != nil {
			if ctx.Err() != nil && (errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)) {
				return nil
			}
			if !chainclient.IsRetryable(err) {
				return err
			}
			// A chain this node cannot reach is a reason to wait, not a reason
			// to exit. Giving up used to end the process -- the supervisor reads
			// a runner returning as the runtime dying -- which turned a chain
			// blip measured in seconds into an outage lasting until somebody
			// noticed, on a host with nothing to restart it.
			//
			// Nothing is lost by waiting. The cursor is durable, so the scan
			// resumes where it stopped, and the node already says it cannot work
			// without having to die to do it: the readiness gate closes and
			// /readyz answers 503 for as long as this keeps failing. The count
			// keeps rising in the log line below, so an outage is visible as a
			// climbing attempt number rather than as silence.
			consecutiveFailures++
			delay = p.retryDelay(consecutiveFailures)
			if p.cfg.OnRetryableFailure != nil {
				p.cfg.OnRetryableFailure(consecutiveFailures, delay, err)
			}
		} else {
			consecutiveFailures = 0
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case <-timer.C:
			source = WakeTick
		case requested := <-p.wake:
			// A wake cuts the wait short, including the backoff after a retryable
			// failure: the caller has evidence the chain moved, and the next scan
			// either reads it or fails again and restores the backoff.
			if !timer.Stop() {
				<-timer.C
			}
			source = requested
		}
	}
}

func (p *KeeperPoller) retryDelay(consecutiveFailures int) time.Duration {
	delay := p.cfg.RetryBackoff
	for i := 1; i < consecutiveFailures; i++ {
		if delay >= p.cfg.MaxRetryBackoff/2 {
			return p.cfg.MaxRetryBackoff
		}
		delay *= 2
	}
	if delay > p.cfg.MaxRetryBackoff {
		return p.cfg.MaxRetryBackoff
	}
	return delay
}
