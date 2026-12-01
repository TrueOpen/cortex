package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// validWithFastJoin is testdata/valid.yaml with keeper.fast_join_lookback_blocks set.
func validWithFastJoin(t *testing.T, lookback string) string {
	t.Helper()
	body, err := os.ReadFile("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(body), "  max_lag_blocks: 100\n", "  max_lag_blocks: 100\n  fast_join_lookback_blocks: "+lookback+"\n", 1)
	if text == string(body) {
		t.Fatal("testdata/valid.yaml has no keeper.max_lag_blocks line to extend")
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestFastJoinLookbackDefaultsToGenesisReplay(t *testing.T) {
	cfg, err := LoadFileWithOverrides("testdata/valid.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keeper.FastJoinLookbackBlocks != 0 {
		t.Fatalf("FastJoinLookbackBlocks = %d, want 0", cfg.Keeper.FastJoinLookbackBlocks)
	}
}

func TestFastJoinLookbackFromYAMLAndOverride(t *testing.T) {
	cfg, err := LoadFileWithOverrides(validWithFastJoin(t, "100800"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keeper.FastJoinLookbackBlocks != 100800 {
		t.Fatalf("FastJoinLookbackBlocks = %d", cfg.Keeper.FastJoinLookbackBlocks)
	}
	cfg, err = LoadFileWithOverrides("testdata/valid.yaml", map[string]string{"keeper_fast_join_lookback_blocks": "50000"})
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Keeper.FastJoinLookbackBlocks != 50000 {
		t.Fatalf("override FastJoinLookbackBlocks = %d", cfg.Keeper.FastJoinLookbackBlocks)
	}
}

func TestFastJoinLookbackBelowTheFloorIsRefused(t *testing.T) {
	_, err := LoadFileWithOverrides(validWithFastJoin(t, "100"), nil)
	if err == nil || !strings.Contains(err.Error(), "keeper.fast_join_lookback_blocks") {
		t.Fatalf("error %v", err)
	}
	if _, err := LoadFileWithOverrides(validWithFastJoin(t, "7200"), nil); err != nil {
		t.Fatalf("the floor itself was refused: %v", err)
	}
}
