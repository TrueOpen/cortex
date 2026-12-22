package daemon

import (
	"bytes"
	"math"
	"slices"
	"time"
)

// HandraiseProfile is one (model_id, profile_version) a standing handraise
// offers. Profiles are listed in ascending (model_id bytes, version) order
// (KC §4.4).
type HandraiseProfile struct {
	ModelID [32]byte
	Version uint32
}

func (p HandraiseProfile) compare(q HandraiseProfile) int {
	if c := bytes.Compare(p.ModelID[:], q.ModelID[:]); c != 0 {
		return c
	}
	switch {
	case p.Version < q.Version:
		return -1
	case p.Version > q.Version:
		return 1
	}
	return 0
}

type memberRef struct {
	SnapshotID  [32]byte `json:"snapshot_id"`
	Slot        uint32   `json:"slot"`
	SlotVersion uint64   `json:"slot_version"`
	Operator    string   `json:"operator"`
}

// handraiseState is what a standing handraise offers, apart from its height,
// nonce and signature.
type handraiseState struct {
	Member    memberRef          `json:"member"`
	AuthNonce uint64             `json:"auth_nonce"`
	Profiles  []HandraiseProfile `json:"profiles"`
	FreeSlots uint32             `json:"free_slots"`
}

func (s handraiseState) equal(o handraiseState) bool {
	return s.Member == o.Member && s.AuthNonce == o.AuthNonce && s.FreeSlots == o.FreeSlots && slices.Equal(s.Profiles, o.Profiles)
}

// shrinks reports whether s offers less than prev: fewer free slots, a dropped
// profile, or a different member or key binding. Those go out at once:
// advertising capacity this node no longer has turns into rejects that count
// against it (CD §5.1 "容量变化先重签常驻举手再拒单"; 参数表: the minimum
// change interval must not delay free-slot reporting).
func (s handraiseState) shrinks(prev handraiseState) bool {
	if s.FreeSlots < prev.FreeSlots || s.Member != prev.Member || s.AuthNonce != prev.AuthNonce {
		return true
	}
	for _, p := range prev.Profiles {
		if !slices.Contains(s.Profiles, p) {
			return true
		}
	}
	return false
}

// dominatedBy reports whether s offers nothing prev did not: the same member
// and key binding, no more free slots, and only Profiles prev offered. Such a
// handraise can be signed from chain facts already held (the fast shrink):
// it can only take away.
func (s handraiseState) dominatedBy(prev handraiseState) bool {
	if s.Member != prev.Member || s.AuthNonce != prev.AuthNonce || s.FreeSlots > prev.FreeSlots {
		return false
	}
	for _, p := range s.Profiles {
		if !slices.Contains(prev.Profiles, p) {
			return false
		}
	}
	return true
}

// CurrentHandraise is the last standing handraise this node signed for one
// Builder, persisted so (issued_height, handraise_nonce) never repeats or goes
// backwards across restarts.
type CurrentHandraise struct {
	IssuedHeight    uint64         `json:"issued_height"`
	Nonce           uint64         `json:"nonce"`
	ExpiryHeight    uint64         `json:"expiry_height"`
	Digest          [32]byte       `json:"digest"`
	State           handraiseState `json:"state"`
	Withdrawn       bool           `json:"withdrawn"`
	SentAtUnixMs    int64          `json:"sent_at_unix_ms"`
	BlockIntervalMs int64          `json:"block_interval_ms"`
	// LapseOf is non-zero for the short-lived copy of a drain withdrawal
	// (drainLapse): the expiry_height of that withdrawal, which a Builder that
	// refused the copy still holds. Nothing follows the copy.
	LapseOf uint64 `json:"lapse_of,omitempty"`
}

func (c *CurrentHandraise) sentAt() time.Time { return time.UnixMilli(c.SentAtUnixMs) }

// validUntil is the last height at which the Builder may hold a handraise of
// this node: the handraise's own expiry_height, or for the copy of a drain
// withdrawal that of the withdrawal.
func (c *CurrentHandraise) validUntil() uint64 { return max(c.ExpiryHeight, c.LapseOf) }

// nextIssue returns the next (issued_height, handraise_nonce): a new height
// restarts the nonce at 0; the same height, or a chain view that went
// backwards, continues after the last pair (KC §4.4: the Builder keeps the
// newest by that pair).
func nextIssue(last *CurrentHandraise, height uint64) (issued, nonce uint64) {
	if last == nil || height > last.IssuedHeight {
		return height, 0
	}
	return last.IssuedHeight, last.Nonce + 1
}

type handraiseAction int

const (
	handraiseNone handraiseAction = iota
	handraiseSend
	handraiseWithdraw
	handraiseDefer
)

// handraiseTiming is the timing of the trigger rule. Margin is the Builder
// gap's margin; zero means shrinkMarginFor(MinChange).
type handraiseTiming struct{ Heartbeat, MinChange, Margin time.Duration }

// decideHandraise is the CD §4.2.0 trigger rule for one Builder. want is what
// the gates allow (nil: offer nothing). canWithdraw says that refusal rests on
// facts rather than on a failed read. resend is set after a new binding, a
// restart or a failed enqueue. last's send time is the Builder gap's start:
// decideAndSend moves it to the binding when the binding is later
// (gapStart).
func decideHandraise(now time.Time, height uint64, last *CurrentHandraise, want *handraiseState, canWithdraw, resend bool, tm handraiseTiming) (handraiseAction, string) {
	if want == nil {
		if canWithdraw && last != nil && !last.Withdrawn && height <= last.ExpiryHeight {
			// Like a shrink, a withdrawal inside the Builder gap would be
			// refused and still recorded here as current; it waits for a later
			// pass instead. Meanwhile the offers it stands for are refused at
			// the offer by the same facts (Dispatcher prechecks: node, bond and
			// key, workload readiness, drain, support scope, chain pause,
			// audit-only, anchor admission, retiring Builder), so holding it
			// never lets the node take work it is withdrawing from.
			if now.Sub(last.sentAt()) < builderGap(tm) {
				return handraiseDefer, "withdrawal held for the Builder gap"
			}
			return handraiseWithdraw, "withdraw"
		}
		return handraiseNone, ""
	}
	if last == nil {
		return handraiseSend, "first"
	}
	since := now.Sub(last.sentAt())
	switch {
	case last.Withdrawn:
		// Recovery from a fact (rotation activated, drain ended, a profile
		// came back): the withdrawal advertised nothing, so this is not
		// growth of a live offer and is not held for the minimum interval.
		return handraiseSend, "reopen"
	case resend:
		// A resend repeats a live offer, so the Builder gap holds it like a
		// shrink: last's send time is that of the newest handraise the Builder
		// may have received, which after a new binding is the binding itself
		// (the outbox replays every unacked handraise as the stream opens), and
		// a resend arriving right behind that replay is refused.
		if since < builderGap(tm) {
			return handraiseDefer, "resend held for the Builder gap"
		}
		return handraiseSend, "resend"
	case height+1 >= last.ExpiryHeight:
		return handraiseSend, "expiring"
	case since >= tm.Heartbeat:
		return handraiseSend, "heartbeat"
	case want.equal(last.State):
		return handraiseNone, ""
	case want.shrinks(last.State):
		// A shrink is not held for the minimum interval, but a Builder refuses
		// any re-sign within half of it (nexus handraise.Registry), and this
		// node never learns of the refusal: current would record a handraise
		// the Builder does not hold, and the Builder would go on counting the
		// slot. Inside that gap the shrink waits for a later pass.
		if since < builderGap(tm) {
			return handraiseDefer, "shrink held for the Builder gap"
		}
		return handraiseSend, "shrink"
	case since >= tm.MinChange:
		return handraiseSend, "change"
	}
	return handraiseDefer, "change held for the minimum interval"
}

// builderGap is how long after a handraise the next one may follow: a
// Builder refuses one re-signed within half of min_change_interval, and
// the margin covers the transit between this node's clock and its.
func builderGap(tm handraiseTiming) time.Duration {
	margin := tm.Margin
	if margin <= 0 {
		margin = shrinkMarginFor(tm.MinChange)
	}
	return tm.MinChange/2 + margin
}

const blockClockWindow = 64

type clockSample struct {
	height uint64
	at     time.Time
}

// blockClock estimates the block interval from (committed height, local time)
// observations. It only turns handraise_ttl_ms into an expiry_height; validity
// is judged by height alone (CD §4.2.0), so an estimation error only makes a
// handraise live a little longer or shorter.
type blockClock struct {
	samples []clockSample
	seed    time.Duration // last persisted estimate, used until two heights are seen
	// maxAge drops samples older than this before a new one is added, so a
	// chain halt does not inflate the estimate for long; 0 keeps them all.
	maxAge time.Duration
	last   time.Duration // the last estimate taken from samples
}

func (c *blockClock) observe(height uint64, at time.Time) {
	if n := len(c.samples); n > 0 && height <= c.samples[n-1].height {
		return
	}
	if c.maxAge > 0 {
		cut := 0
		for cut < len(c.samples) && at.Sub(c.samples[cut].at) > c.maxAge {
			cut++
		}
		c.samples = c.samples[cut:]
	}
	c.samples = append(c.samples, clockSample{height, at})
	if len(c.samples) > blockClockWindow {
		c.samples = c.samples[len(c.samples)-blockClockWindow:]
	}
	if d, ok := c.fromSamples(); ok {
		c.last = d
	}
}

func (c *blockClock) fromSamples() (time.Duration, bool) {
	if n := len(c.samples); n >= 2 {
		first, last := c.samples[0], c.samples[n-1]
		if d := last.at.Sub(first.at) / time.Duration(last.height-first.height); d > 0 {
			return d, true
		}
	}
	return 0, false
}

// interval is the estimate from the samples, else the last one taken before
// old samples were dropped, else the persisted seed.
func (c *blockClock) interval() (time.Duration, bool) {
	if d, ok := c.fromSamples(); ok {
		return d, true
	}
	if c.last > 0 {
		return c.last, true
	}
	return c.seed, c.seed > 0
}

// expiryHeight is issued + ceil(ttl / interval), at least one block.
func (c *blockClock) expiryHeight(issued uint64, ttl time.Duration) (uint64, bool) {
	iv, ok := c.interval()
	if !ok {
		return 0, false
	}
	blocks := max(uint64((ttl+iv-1)/iv), 1)
	if issued > math.MaxUint64-blocks {
		return 0, false
	}
	return issued + blocks, true
}
