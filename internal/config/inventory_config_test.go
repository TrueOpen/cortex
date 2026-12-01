package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validWithInventory(t *testing.T, block string) string {
	t.Helper()
	body, err := os.ReadFile("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, append(body, []byte("\ninventory:\n"+block)...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestInventoryIsOffByDefault(t *testing.T) {
	cfg, err := LoadFileWithOverrides("testdata/valid.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Inventory != (InventoryConfig{}) {
		t.Fatalf("inventory %+v", cfg.Inventory)
	}
}

func TestInventoryFromYAMLAndOverrides(t *testing.T) {
	cfg, err := LoadFileWithOverrides(validWithInventory(t, "  enabled: true\n  region: SG\n  validity_blocks: 1200\n  refresh_interval_ms: 600000\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Inventory.Enabled || cfg.Inventory.Region != "SG" || cfg.Inventory.ValidityBlocks != 1200 || cfg.Inventory.RefreshIntervalMS != 600000 {
		t.Fatalf("inventory %+v", cfg.Inventory)
	}
	cfg, err = LoadFileWithOverrides("testdata/valid.yaml", map[string]string{
		"inventory_enabled": "true", "inventory_source": "none", "inventory_nvidia_smi_path": "/usr/bin/nvidia-smi", "inventory_region": "DE",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Inventory.Enabled || cfg.Inventory.Source != InventorySourceNone || cfg.Inventory.NvidiaSMIPath != "/usr/bin/nvidia-smi" || cfg.Inventory.Region != "DE" {
		t.Fatalf("override inventory %+v", cfg.Inventory)
	}
}

func TestInventoryValuesAreChecked(t *testing.T) {
	for block, want := range map[string]string{
		"  region: sg\n":           "inventory.region",
		"  region: SGP\n":          "inventory.region",
		"  source: nvml\n":         "inventory.source",
		"  validity_blocks: 1\n":   "inventory.validity_blocks",
		"  validity_blocks: 14401": "inventory.validity_blocks",
	} {
		if _, err := LoadFileWithOverrides(validWithInventory(t, block), nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: error %v", block, err)
		}
	}
	if _, err := LoadFileWithOverrides(validWithInventory(t, "  validity_blocks: 14400\n"), nil); err != nil {
		t.Fatalf("the Builders' cap itself was refused: %v", err)
	}
}
