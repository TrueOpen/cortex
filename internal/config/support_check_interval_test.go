package config

import (
	"strings"
	"testing"
	"time"
)

func TestSupportCheckInterval(t *testing.T) {
	for _, tc := range []struct {
		keeper string
		want   time.Duration
	}{
		{"", time.Minute},
		{"keeper:\n  support_check_interval_ms: 5000\n", 5 * time.Second},
	} {
		cfg, err := LoadFileWithOverrides(writeConfig(t, txPollAttemptsBase+tc.keeper), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.Keeper.SupportCheckInterval(); got != tc.want {
			t.Fatalf("%q: %s, want %s", tc.keeper, got, tc.want)
		}
	}
	_, err := LoadFileWithOverrides(writeConfig(t, txPollAttemptsBase+"keeper:\n  support_check_interval_ms: 60001\n"), nil)
	if err == nil || !strings.Contains(err.Error(), "keeper.support_check_interval_ms") {
		t.Fatalf("an interval above a minute = %v, want it refused", err)
	}
}
