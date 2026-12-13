package config

import (
	"fmt"
	"strings"
)

// AuditMaterialConfig is the Worker side of the V1 audit material plane (C4):
// upload of the encrypted material of a sampled task, the per-object key kept
// until the audit concludes, self-rescue of the material lock and the
// AuditKeyService a Task Builder fetches the key back from. Off by default;
// with enabled false the node starts no goroutine, listener, chain read or
// transaction for it.
type AuditMaterialConfig struct {
	Enabled bool `yaml:"enabled"`
	// KeyDir holds the per-object keys, receipts and envelopes. It must be on a
	// ramfs mount (no swap); the default is /mnt/trueopen-ramfs/audit-keys.
	KeyDir string `yaml:"key_dir"`
	// AllowNonRAMFSForTests skips the ramfs mount check. Tests only.
	AllowNonRAMFSForTests bool `yaml:"allow_non_ramfs_for_tests"`
	// PollIntervalMS spaces the passes over this Worker's executed tasks.
	PollIntervalMS uint64 `yaml:"poll_interval_ms"`
	// RescueMarginBlocks: submit the held receipt when the Worker-side window
	// has at most this many blocks left (design value 60).
	RescueMarginBlocks uint64 `yaml:"rescue_margin_blocks"`
	// LifecycleCapBlocks mirrors max_audit_lifecycle_blocks (195,000).
	LifecycleCapBlocks uint64 `yaml:"lifecycle_cap_blocks"`
	// KeyServiceListen serves cortex.v1.AuditKeyService on this TCP address;
	// empty serves nothing.
	KeyServiceListen string `yaml:"key_service_listen"`
}

const defaultAuditKeyDir = "/mnt/trueopen-ramfs/audit-keys"

// WithDefaults fills the unset fields.
func (a AuditMaterialConfig) WithDefaults() AuditMaterialConfig {
	if strings.TrimSpace(a.KeyDir) == "" {
		a.KeyDir = defaultAuditKeyDir
	}
	if a.PollIntervalMS == 0 {
		a.PollIntervalMS = 2000
	}
	if a.RescueMarginBlocks == 0 {
		a.RescueMarginBlocks = 60
	}
	if a.LifecycleCapBlocks == 0 {
		a.LifecycleCapBlocks = 195_000
	}
	return a
}

// Validate checks the block only when it is enabled.
func (a AuditMaterialConfig) Validate(txEnabled bool) error {
	if !a.Enabled {
		return nil
	}
	d := a.WithDefaults()
	if !txEnabled {
		return fmt.Errorf("audit_material needs tx.enabled: the Worker submits its own material receipt when the Task Builder does not")
	}
	if d.RescueMarginBlocks >= 225 {
		return fmt.Errorf("audit_material.rescue_margin_blocks must stay below the 225-block upload window")
	}
	if d.LifecycleCapBlocks < 192_825 {
		return fmt.Errorf("audit_material.lifecycle_cap_blocks must cover the 192,825-block worst path")
	}
	return nil
}
