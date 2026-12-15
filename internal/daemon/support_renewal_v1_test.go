package daemon

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/TrueOpen/cortex/internal/v1verify"
)

// Package C round 3 R1: a V1 Verifier asks the judge before renewing; a
// model it cannot judge is not renewed and its support is withdrawn while
// the chain still shows it declared (spaced, not on every tick); a model the
// judge cannot decide on is left alone for the tick.
func TestSupportRenewerNeverRenewsAnUnjudgeableModel(t *testing.T) {
	renewer, confirmer := renewalFixture(t, 1000, 800, nil) // due for renewal
	now := time.Unix(1_000_000, 0)
	renewer.cfg.Now = func() time.Time { return now }
	var withdrawn []string
	judgeErr := fmt.Errorf("%w: the chain does not record the panel's step_seed", v1verify.ErrNotJudgeable)
	renewer.cfg.Judge = func(context.Context, string) error { return judgeErr }
	renewer.cfg.Withdraw = func(_ context.Context, model string) error { withdrawn = append(withdrawn, model); return nil }

	renewer.RunOnce(context.Background())
	if len(confirmer.calls) != 0 || len(withdrawn) != 1 {
		t.Fatalf("an unjudgeable model: renewals=%v withdrawals=%v", confirmer.calls, withdrawn)
	}
	renewer.RunOnce(context.Background())
	if len(withdrawn) != 1 {
		t.Fatal("the withdrawal is spaced, not sent on every tick")
	}
	now = now.Add(SupportResubmitInterval)
	renewer.RunOnce(context.Background())
	if len(withdrawn) != 2 || len(confirmer.calls) != 0 {
		t.Fatalf("while the chain still shows the support, the withdrawal is repeated: %v", withdrawn)
	}

	// A judge that cannot decide (a chain read failed): neither renewed nor withdrawn.
	renewer.cfg.Judge = func(context.Context, string) error { return errors.New("keeper unreachable") }
	withdrawn = nil
	now = now.Add(SupportResubmitInterval)
	renewer.RunOnce(context.Background())
	if len(confirmer.calls) != 0 || len(withdrawn) != 0 {
		t.Fatalf("undecided: renewals=%v withdrawals=%v", confirmer.calls, withdrawn)
	}

	// Judgeable again: renewed as before.
	renewer.cfg.Judge = func(context.Context, string) error { return nil }
	renewer.RunOnce(context.Background())
	if len(confirmer.calls) != 1 {
		t.Fatalf("a judgeable model is renewed: %v", confirmer.calls)
	}
}

// A model whose support the chain no longer shows declared is not withdrawn
// again.
func TestSupportRenewerDoesNotWithdrawUndeclaredSupport(t *testing.T) {
	renewer, confirmer := renewalFixture(t, 1000, 800, func(r *staticKeeperIdentityReader) { r.support.DeclaredSupport = false })
	withdrawals := 0
	renewer.cfg.Judge = func(context.Context, string) error { return v1verify.ErrNotJudgeable }
	renewer.cfg.Withdraw = func(context.Context, string) error { withdrawals++; return nil }
	renewer.RunOnce(context.Background())
	if withdrawals != 0 || len(confirmer.calls) != 0 {
		t.Fatalf("withdrawals=%d renewals=%v", withdrawals, confirmer.calls)
	}
}

// A failed withdrawal is retried after SupportWithdrawRetry.
func TestSupportRenewerRetriesAFailedWithdrawalSoon(t *testing.T) {
	renewer, _ := renewalFixture(t, 1000, 800, nil)
	now := time.Unix(2_000_000, 0)
	renewer.cfg.Now = func() time.Time { return now }
	tries, fail := 0, true
	renewer.cfg.Judge = func(context.Context, string) error { return v1verify.ErrNotJudgeable }
	renewer.cfg.Withdraw = func(context.Context, string) error {
		tries++
		if fail {
			return errors.New("workload is not active")
		}
		return nil
	}
	renewer.RunOnce(context.Background())
	now = now.Add(SupportWithdrawRetry - time.Second)
	renewer.RunOnce(context.Background())
	if tries != 1 {
		t.Fatalf("retried before SupportWithdrawRetry: %d", tries)
	}
	fail = false
	now = now.Add(2 * time.Second)
	renewer.RunOnce(context.Background())
	if tries != 2 {
		t.Fatalf("not retried after SupportWithdrawRetry: %d", tries)
	}
}
