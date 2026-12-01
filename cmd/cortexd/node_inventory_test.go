package main

import (
	"strings"
	"testing"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
)

func TestLoopbackEndpoint(t *testing.T) {
	for endpoint, want := range map[string]bool{
		"http://127.0.0.1:8000": true, "http://localhost:8000/v1": true, "127.0.0.1:50051": true,
		"http://[::1]:8000": true, "https://10.0.0.5:8000": false, "gpu-host.internal:50051": false, "": false,
	} {
		if got := loopbackEndpoint(endpoint); got != want {
			t.Errorf("loopbackEndpoint(%q) = %v, want %v", endpoint, got, want)
		}
	}
}

// The inventory is reported only when the local GPUs are the engine's.
func TestNodeInventoryStaysOffWhereTheLocalGPUsAreNotTheEngines(t *testing.T) {
	base := func() config.Config {
		var cfg config.Config
		cfg.Mode = config.ModeReal
		cfg.Inventory.Enabled = true
		cfg.ModelManagement.Transport = "local"
		cfg.ModelManagement.Endpoint = "http://127.0.0.1:8000"
		return cfg
	}
	rt := &daemon.Runtime{}
	for name, tc := range map[string]struct {
		edit func(*config.Config)
		why  string
	}{
		"disabled":       {func(c *config.Config) { c.Inventory.Enabled = false }, ""},
		"source none":    {func(c *config.Config) { c.Inventory.Source = config.InventorySourceNone }, "source is none"},
		"fake transport": {func(c *config.Config) { c.ModelManagement.Transport = "fake" }, "transport is fake"},
		"audit only": {func(c *config.Config) {
			c.Verifier.Audit.Enabled, c.Verifier.Audit.Only = true, true
		}, "audit-only"},
		"remote engine": {func(c *config.Config) { c.ModelManagement.Endpoint = "http://10.0.0.5:8000" }, "not on this host"},
		"no Builder":    {func(*config.Config) {}, "no Builder"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base()
			tc.edit(&cfg)
			reporter, why := newNodeInventoryReporter(cfg, rt)
			if reporter != nil || (tc.why == "" && why != "") || (tc.why != "" && !strings.Contains(why, tc.why)) {
				t.Fatalf("reporter %v, why %q, want %q", reporter != nil, why, tc.why)
			}
		})
	}
}
