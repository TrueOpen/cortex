package v1verify

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"
)

// The holder is unreachable, another Task Builder of the task serves the same
// envelope: the seat verifies from that copy and reports nothing.
func TestUnreachableHolderFallsBackToAnotherTaskBuilder(t *testing.T) {
	f := newFixture(t)
	other := addr(t, 0xB2)
	f.chain.builders = []string{other, f.holder}
	f.fetch.serve = map[string]Download{other: f.download}
	f.track()
	f.step()
	if len(f.tx.commits) != 1 || len(f.tx.reports) != 0 || f.record().FetchFailures != 0 {
		t.Fatalf("commits=%d reports=%v record=%+v although %s serves the locked envelope", len(f.tx.commits), f.tx.reports, f.record(), other)
	}
	if !slices.Equal(f.fetch.calls, []string{f.holder, other}) {
		t.Fatalf("the holder is asked first: %v", f.fetch.calls)
	}
	if f.engine.Stats().ReplicaDownloads != 1 {
		t.Fatalf("stats %+v", f.engine.Stats())
	}
}

// A healthy holder is the only one asked.
func TestHealthyHolderIsTheOnlySource(t *testing.T) {
	f := newFixture(t)
	f.chain.builders = []string{addr(t, 0xB2), f.holder, addr(t, 0xB3)}
	f.track()
	f.step()
	if len(f.tx.commits) != 1 || !slices.Equal(f.fetch.calls, []string{f.holder}) {
		t.Fatalf("commits=%d calls=%v", len(f.tx.commits), f.fetch.calls)
	}
}

// A copy that does not match the chain's lock is that source's failure: the
// next one is asked, and the holder is not reported as serving a corrupt
// material.
func TestForgedCopyIsSkippedAndNotHeldAgainstTheHolder(t *testing.T) {
	forged := func(f *fixture) Download {
		d := f.download
		d.Envelope = bytes.Clone(d.Envelope)
		d.Envelope[len(d.Envelope)-1] ^= 1
		return d
	}
	f := newFixture(t)
	liar, honest := addr(t, 0xB2), addr(t, 0xB3)
	f.chain.builders = []string{liar, honest, f.holder}
	f.fetch.serve = map[string]Download{liar: forged(f), honest: f.download}
	f.track()
	f.step()
	if len(f.tx.commits) != 1 || len(f.tx.reports) != 0 {
		t.Fatalf("commits=%d reports=%v", len(f.tx.commits), f.tx.reports)
	}

	g := newFixture(t)
	g.chain.builders = []string{liar, g.holder}
	g.fetch.serve = map[string]Download{liar: forged(g)}
	g.track()
	g.step()
	if r := g.record(); r.LastFailureKind != FailureUnavailable || len(g.tx.reports) != 0 || len(g.tx.commits) != 0 {
		t.Fatalf("a forged copy was held against the holder: %+v reports=%v", r, g.tx.reports)
	}

	// The holder's own mismatching answer keeps its meaning when nobody else
	// serves, and does no harm when somebody does.
	k := newFixture(t)
	k.chain.builders = []string{honest, k.holder}
	k.fetch.serve = map[string]Download{k.holder: forged(k)}
	k.track()
	k.step()
	if r := k.record(); r.LastFailureKind != FailureCorrupt || len(k.tx.reports) != 1 {
		t.Fatalf("the holder's corrupt material: %+v reports=%v", r, k.tx.reports)
	}
	m := newFixture(t)
	m.chain.builders = []string{honest, m.holder}
	m.fetch.serve = map[string]Download{m.holder: forged(m), honest: m.download}
	m.track()
	m.step()
	if len(m.tx.commits) != 1 || len(m.tx.reports) != 0 {
		t.Fatalf("commits=%d reports=%v", len(m.tx.commits), m.tx.reports)
	}
}

// Task Builders without a copy (or of an older version) answer NOT_HOLDER:
// the failure stays the holder's, and the report goes out in time.
func TestNoCopyAnywhereReportsInTime(t *testing.T) {
	f := newFixture(t)
	other := addr(t, 0xB2)
	f.chain.builders = []string{other, f.holder}
	f.fetch.serve = nil
	f.fetch.notHolder = map[string]string{other: f.holder}
	f.track()
	reportedAt := uint64(0)
	for h := uint64(110); h <= 199; h++ {
		f.chain.set(func(c *fakeChain) { c.height = h })
		f.step()
		if reportedAt == 0 && len(f.tx.reports) > 0 {
			reportedAt = h
		}
	}
	if len(f.tx.reports) != 1 || f.tx.reports[0] != ReasonBuilderUnavailable || reportedAt != 132 {
		t.Fatalf("reports=%v at %d", f.tx.reports, reportedAt)
	}
	if f.engine.Stats().NotHolderReroutes != 0 {
		t.Fatal("another Builder's NOT_HOLDER is not a re-route")
	}
}

// hangingFetcher hangs at one Builder until its context ends.
type hangingFetcher struct {
	inner Fetcher
	hang  string
	ended atomic.Int32
}

func (h *hangingFetcher) Fetch(ctx context.Context, holder string, id [32]byte) (Download, error) {
	if holder == h.hang {
		<-ctx.Done()
		h.ended.Add(1)
		return Download{}, ctx.Err()
	}
	return h.inner.Fetch(ctx, holder, id)
}

// A holder that hangs instead of failing does not use up the seat's window.
func TestHangingHolderIsHedged(t *testing.T) {
	f := newFixture(t)
	other := addr(t, 0xB2)
	f.chain.builders = []string{other, f.holder}
	f.fetch.serve = map[string]Download{other: f.download}
	f.engine = f.newEngine(Config{SourceHedgeAfter: 20 * time.Millisecond, PollEvery: 5 * time.Millisecond})
	h := &hangingFetcher{inner: f.fetch, hang: f.holder}
	f.engine.fetch = h
	f.track()
	f.step()
	if len(f.tx.commits) != 1 || len(f.tx.reports) != 0 {
		t.Fatalf("commits=%d reports=%v", len(f.tx.commits), f.tx.reports)
	}
	for i := 0; h.ended.Load() == 0; i++ {
		if i > 200 {
			t.Fatal("the hanging download was not ended")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// This node's own fault at the holder is still not reported when the others
// fail too.
func TestLocalFaultStaysUnreportedWithOtherSources(t *testing.T) {
	f := newFixture(t)
	other := addr(t, 0xB2)
	f.chain.builders = []string{other, f.holder}
	f.fetch.fail = errors.Join(ErrLocalFault, errors.New("no nonce"))
	f.track()
	for h := uint64(110); h <= 199; h++ {
		f.chain.set(func(c *fakeChain) { c.height = h })
		_ = f.engine.Step(context.Background(), f.taskHex)
	}
	if len(f.tx.reports) != 0 {
		t.Fatalf("reports %v", f.tx.reports)
	}
}
