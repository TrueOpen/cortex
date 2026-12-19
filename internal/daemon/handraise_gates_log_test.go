package daemon

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
)

func newLoggedGates(t *testing.T, chain *fakeHandraiseChain, bids map[string]uint64) (*handraiseGates, *bytes.Buffer, *time.Time) {
	t.Helper()
	logs := &bytes.Buffer{}
	g, err := newHandraiseGates(hrCortex, chain, &fakeHandraiseLocal{ready: true, free: 3, freeOK: true}, hrProfileRefs(), bids,
		slog.New(slog.NewTextHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	g.now = func() time.Time { return now }
	return g, logs, &now
}

func logLines(logs *bytes.Buffer, substr string) []string {
	var out []string
	for _, line := range strings.Split(logs.String(), "\n") {
		if strings.Contains(line, substr) {
			out = append(out, line)
		}
	}
	return out
}

// A node whose every Profile is left out from the first evaluation has an
// eligible set that never changes (empty, then empty). It used to log
// nothing; it now warns once per Profile at the first evaluation, with the
// reason, and is silent after that while nothing changes.
func TestHandraiseGatesWarnAtStartupWhenEveryProfileIsLeftOut(t *testing.T) {
	ctx := context.Background()
	chain := newFakeHandraiseChain(t)
	for key, s := range chain.scopes {
		s.Support.SupportFreshUntilEpoch = 10 // height 1000 / 100 = epoch 10: stale
		chain.scopes[key] = s
	}
	g, logs, _ := newLoggedGates(t, chain, hrBids())
	if r := g.evaluate(ctx, 100, true); r.state != nil {
		t.Fatalf("offer %+v, want none", r.state)
	}
	lines := logLines(logs, "profile left out of standing handraise at startup")
	if len(lines) != 3 {
		t.Fatalf("%d startup lines, want one per Profile (3):\n%s", len(lines), logs)
	}
	for _, line := range lines {
		if !strings.Contains(line, "level=WARN") || !strings.Contains(line, "support is stale") || !strings.Contains(line, "model_id=") {
			t.Fatalf("startup line %q, want a warning naming the model and the reason", line)
		}
	}
	// Later evaluations, same facts, later heights: nothing more.
	for h := uint64(101); h < 110; h++ {
		g.evaluate(ctx, h, true)
	}
	if n := len(logLines(logs, "left out of standing handraise")); n != 3 {
		t.Fatalf("%d lines after nine more evaluations, want still 3:\n%s", n, logs)
	}
}

// The start-up warning covers a Profile left out next to eligible ones, and
// a set that changes later is logged under the old rule (once per change).
func TestHandraiseGatesStartupWarningThenSetChangeRule(t *testing.T) {
	ctx := context.Background()
	chain := newFakeHandraiseChain(t)
	bids := hrBids()
	delete(bids, config.MinPriceBidKey(hrModelAB, 2))
	g, logs, _ := newLoggedGates(t, chain, bids)
	if r := g.evaluate(ctx, 100, true); r.state == nil || len(r.state.Profiles) != 2 {
		t.Fatalf("offer %+v, want two profiles", r.state)
	}
	if lines := logLines(logs, "at startup"); len(lines) != 1 || !strings.Contains(lines[0], "no min_price_bid (H4)") {
		t.Fatalf("startup lines %q, want the one Profile without a price", lines)
	}
	logs.Reset()
	// A second Profile goes stale: the set changed, both left-out Profiles are logged once, at info.
	key := config.MinPriceBidKey(hrModelCD, 1)
	s := chain.scopes[key]
	s.Support.SupportFreshUntilEpoch = 10
	chain.scopes[key] = s
	g.evaluate(ctx, 101, true)
	g.evaluate(ctx, 102, true)
	lines := logLines(logs, "profile left out of standing handraise")
	if len(lines) != 2 {
		t.Fatalf("%d lines after the set changed, want 2:\n%s", len(lines), logs)
	}
	for _, line := range lines {
		if !strings.Contains(line, "level=INFO") || strings.Contains(line, "at startup") {
			t.Fatalf("line %q, want the plain info line of a set change", line)
		}
	}
}

// The reason of a Profile that stays left out often changes after start (the
// engine becomes ready, and the lasting reason shows). The new reason is
// logged, at most once per leftOutReasonLogInterval.
func TestHandraiseGatesLogAChangedReasonRateLimited(t *testing.T) {
	g, logs, now := newLoggedGates(t, newFakeHandraiseChain(t), hrBids())
	p := hrProfile(hrModelAB, 1)
	verdict := func(why string) []profileVerdict {
		return []profileVerdict{{HandraiseProfile: p, class: profileExcluded, why: why}}
	}
	g.logEligible(verdict("H2: local mm7 worker has not passed readiness"))
	if n := len(logLines(logs, "at startup")); n != 1 {
		t.Fatalf("%d startup lines, want 1:\n%s", n, logs)
	}
	logs.Reset()
	// The reason changes inside the interval: held back, not lost.
	*now = now.Add(10 * time.Second)
	g.logEligible(verdict("H2: env class"))
	if logs.Len() != 0 {
		t.Fatalf("a changed reason inside the interval was logged:\n%s", logs)
	}
	*now = now.Add(leftOutReasonLogInterval)
	g.logEligible(verdict("H2: env class"))
	g.logEligible(verdict("H2: env class"))
	lines := logLines(logs, "still left out of standing handraise, for a new reason")
	if len(lines) != 1 || !strings.Contains(lines[0], "level=WARN") || !strings.Contains(lines[0], "env class") {
		t.Fatalf("lines %q, want one warning with the new reason:\n%s", lines, logs)
	}
	// A reason that changes on every pass is logged once per interval, not per pass.
	logs.Reset()
	for i := range 30 {
		*now = now.Add(time.Second)
		g.logEligible(verdict(fmt.Sprintf("H2: volatile %d", i)))
	}
	if n := len(logLines(logs, "left out")); n != 0 {
		t.Fatalf("%d lines for a volatile reason inside one interval, want 0:\n%s", n, logs)
	}
}

// The case that cost an hour on testnet: the local registry's env_class_id
// is not the one the operator declared on chain. The line names both values.
func TestHandraiseGatesStartupWarningNamesBothEnvClassIDs(t *testing.T) {
	p := hrProfile(hrModelAB, 1)
	for name, tc := range map[string]struct {
		cause     *chainclient.EnvClassMismatchError
		wantChain string
	}{
		"different class declared": {&chainclient.EnvClassMismatchError{Operator: hrCortex, Local: "aa11", OnChain: "bb22", Declared: true}, "chain_env_class_id=bb22"},
		"none declared":            {&chainclient.EnvClassMismatchError{Operator: hrCortex, Local: "aa11"}, `chain_env_class_id="(none declared)"`},
	} {
		t.Run(name, func(t *testing.T) {
			g, logs, _ := newLoggedGates(t, newFakeHandraiseChain(t), hrBids())
			// The error as servesMM7Profile wraps it and readProfiles records it.
			err := fmt.Errorf("mm7 operator env_class on-chain check failed: %w", tc.cause)
			g.logEligible([]profileVerdict{{HandraiseProfile: p, class: profileExcluded, why: "H2: " + err.Error(), cause: err}})
			lines := logLines(logs, "at startup")
			if len(lines) != 1 {
				t.Fatalf("%d startup lines, want 1:\n%s", len(lines), logs)
			}
			for _, want := range []string{"level=WARN", "local_env_class_id=aa11", tc.wantChain, "env_class", "fix="} {
				if !strings.Contains(lines[0], want) {
					t.Fatalf("line %q lacks %q", lines[0], want)
				}
			}
		})
	}
}
