package daemon

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/v1verify"
)

// countingIdentityReader counts the freshness reads and can fail them.
type countingIdentityReader struct {
	staticKeeperIdentityReader
	reads *int
	err   *error
}

func (r countingIdentityReader) ModelSupport(ctx context.Context, operator, model string) (chainclient.ModelSupportSnapshot, error) {
	*r.reads++
	if *r.err != nil {
		return chainclient.ModelSupportSnapshot{}, *r.err
	}
	return r.staticKeeperIdentityReader.ModelSupport(ctx, operator, model)
}

type intervalFixture struct {
	*SupportRenewer
	confirmer *renewalConfirmer
	now       time.Time
	height    uint64
	reads     int
	readErr   error
}

// newIntervalFixture is a renewer over the testnet window (180 epochs of 600
// blocks) with support refreshed at height 100000, ticking every 500 ms and
// checking every minute, at 0.6 s a block.
func newIntervalFixture(t *testing.T) *intervalFixture {
	t.Helper()
	f := &intervalFixture{now: time.Unix(1_000_000, 0), height: 100_000}
	f.SupportRenewer, f.confirmer = renewalFixture(t, 108_000, 0, nil)
	f.cfg.Keeper = countingIdentityReader{staticKeeperIdentityReader: f.cfg.Keeper.(staticKeeperIdentityReader), reads: &f.reads, err: &f.readErr}
	f.cfg.Now = func() time.Time { return f.now }
	f.cfg.Height = func(context.Context) (uint64, error) { return f.height, nil }
	f.cfg.CheckInterval = time.Minute
	return f
}

// run ticks every 500 ms for d, advancing the chain with the clock.
func (f *intervalFixture) run(d time.Duration) {
	start, height := f.now, f.height
	for e := time.Duration(0); e < d; e += 500 * time.Millisecond {
		f.now, f.height = start.Add(e), height+uint64(e/(600*time.Millisecond))
		f.tick(context.Background())
	}
	f.now, f.height = start.Add(d), height+uint64(d/(600*time.Millisecond))
}

func TestSupportIsReadAtStartAndThenOncePerCheckInterval(t *testing.T) {
	f := newIntervalFixture(t)
	f.tick(context.Background())
	if f.reads != 1 {
		t.Fatalf("%d reads at the first tick, want 1", f.reads)
	}
	f.now = f.now.Add(500 * time.Millisecond)
	f.run(10*time.Minute - time.Second)
	if f.reads != 10 || len(f.confirmer.calls) != 0 {
		t.Fatalf("%d reads and %d renewals in 10 minutes, want 10 and 0", f.reads, len(f.confirmer.calls))
	}
}

// The renewal goes out at the block it is due, as with a check on every tick.
func TestSupportRenewalIsNotDelayedByTheCheckInterval(t *testing.T) {
	const due = 100_000 + 81_000 // three quarters of the window
	f := newIntervalFixture(t)
	f.height = due - 2000
	for f.height < due+10 && len(f.confirmer.calls) == 0 {
		f.run(500 * time.Millisecond)
		f.height++ // one block a tick: faster than the chain
	}
	if len(f.confirmer.calls) != 1 || f.height > due+2 {
		t.Fatalf("%d renewals by height %d, want 1 at %d", len(f.confirmer.calls), f.height, due)
	}
	if f.reads > 2000/100+supportNearBlocks+2 {
		t.Fatalf("%d reads over the last 2000 blocks before a renewal", f.reads)
	}
	// Until the chain shows the refresh, the check stays on every tick.
	reads := f.reads
	f.run(5 * time.Second)
	if f.reads != reads+10 {
		t.Fatalf("%d reads in 10 ticks after a submission, want 10", f.reads-reads)
	}
}

func TestSupportCheckRetriesAFailedReadAtTheNextTick(t *testing.T) {
	f := newIntervalFixture(t)
	f.readErr = errors.New("node offline")
	f.run(5 * time.Second)
	if f.reads != 10 {
		t.Fatalf("%d reads in 10 ticks while they fail, want 10", f.reads)
	}
	f.readErr = nil
	f.run(5 * time.Second)
	if f.reads != 11 {
		t.Fatalf("%d reads after recovery, want 1", f.reads-10)
	}
	// After a renewal that failed the chain is still read at every tick; the renewal itself backs off.
	reads := f.reads
	f.height = 100_000 + 90_000
	f.nextCheck = time.Time{}
	f.confirmer.err = errors.New("every Builder refused")
	f.run(5 * time.Second)
	if f.reads != reads+10 || len(f.confirmer.calls) != 2 {
		t.Fatalf("%d reads and %d renewals in 10 ticks, want 10 and 2", f.reads-reads, len(f.confirmer.calls))
	}
}

// A model this node stops being able to judge loses its support at the next
// tick, not at the next freshness check.
func TestJudgeIsAskedBetweenFreshnessChecks(t *testing.T) {
	f := newIntervalFixture(t)
	var judge error
	withdrawals := 0
	f.cfg.Judge = func(context.Context, string) error { return judge }
	f.cfg.Withdraw = func(context.Context, string) error { withdrawals++; return nil }
	f.run(5 * time.Second)
	if f.reads != 1 || withdrawals != 0 {
		t.Fatalf("judgeable: %d reads, %d withdrawals", f.reads, withdrawals)
	}
	judge = v1verify.ErrNotJudgeable
	f.run(500 * time.Millisecond)
	if withdrawals != 1 {
		t.Fatalf("%d withdrawals one tick after the model became unjudgeable, want 1", withdrawals)
	}
}
