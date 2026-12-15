package config

import (
	"fmt"
	"net/url"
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
	// PollIntervalMS spaces the passes over the sampled tasks this node is
	// driving (an upload to retry, a held receipt to rescue at the margin).
	// Tasks are added by the chain's sampling events, not by scanning the
	// local records.
	PollIntervalMS uint64 `yaml:"poll_interval_ms"`
	// ReconcileIntervalMS spaces the slow pass over every task with material
	// in the key directory (recovery after a restart, tasks that did not fit
	// the watch set). Default 300000 (5 minutes).
	ReconcileIntervalMS uint64 `yaml:"reconcile_interval_ms"`
	// WatchLimit bounds the in-memory set of sampled tasks driven between
	// reconcile passes. Default 4096.
	WatchLimit int `yaml:"watch_limit"`
	// RescueMarginBlocks: submit the held receipt when the Worker-side window
	// has at most this many blocks left (design value 60).
	RescueMarginBlocks uint64 `yaml:"rescue_margin_blocks"`
	// LifecycleCapBlocks mirrors max_audit_lifecycle_blocks (195,000).
	LifecycleCapBlocks uint64 `yaml:"lifecycle_cap_blocks"`
	// KeyServiceListen serves cortex.v1.AuditKeyService over TLS on this TCP
	// address. Required when enabled.
	KeyServiceListen string `yaml:"key_service_listen"`
	// KeyServiceEndpoint is the externally reachable https URL of that
	// service. It is signed, with the SHA-256 of the service's TLS leaf
	// certificate, into every upload confirmation so a Task Builder can fetch
	// the key back over a pinned connection. Required when enabled.
	KeyServiceEndpoint string `yaml:"key_service_endpoint"`
	// KeyServiceTLSCertFile and KeyServiceTLSKeyFile name the service's
	// certificate and key (PEM). Both empty: a self-signed certificate is
	// generated and kept (0600) in key_dir.
	KeyServiceTLSCertFile string `yaml:"key_service_tls_cert_file"`
	KeyServiceTLSKeyFile  string `yaml:"key_service_tls_key_file"`
	// MaxKeyDirBytes and MaxKeyDirTasks bound the RAM the key directory may
	// hold. At AdmissionBrakeBPS of either the node stops taking new orders;
	// at the limit no new material is prepared. Retained material is never
	// evicted. Defaults 4 GiB, 20000 tasks, 8000 (80%): sixteen text orders
	// of 131072 output tokens (about 126 MiB of room each at accept, C4 R2)
	// fit under the brake with room for the material of sampled tasks.
	MaxKeyDirBytes    int64  `yaml:"max_key_dir_bytes"`
	MaxKeyDirTasks    int    `yaml:"max_key_dir_tasks"`
	AdmissionBrakeBPS uint32 `yaml:"admission_brake_bps"`
	// ReservationGraceBlocks: an accepted order holds room in the key
	// directory for its material until it is sampled, or until this many
	// blocks past its order_expire_height (its draw has passed by then).
	// Default 1000.
	ReservationGraceBlocks uint64 `yaml:"reservation_grace_blocks"`
}

const (
	defaultAuditKeyDir           = "/mnt/trueopen-ramfs/audit-keys"
	defaultAuditMaxKeyDirBytes   = 4 << 30
	defaultAuditMaxKeyDirTasks   = 20_000
	defaultAuditBrakeBPS         = 8_000
	defaultAuditWatchLimit       = 4_096
	defaultAuditReconcileMS      = 300_000
	defaultAuditMaterialPollMS   = 2_000
	defaultAuditRescueMargin     = 60
	defaultAuditLifecycleCap     = 195_000
	minAuditLifecycleCapBlocks   = 192_825
	auditMaterialUploadWindowMax = 225
	defaultAuditReservationGrace = 1_000
)

// WithDefaults fills the unset fields.
func (a AuditMaterialConfig) WithDefaults() AuditMaterialConfig {
	if strings.TrimSpace(a.KeyDir) == "" {
		a.KeyDir = defaultAuditKeyDir
	}
	if a.PollIntervalMS == 0 {
		a.PollIntervalMS = defaultAuditMaterialPollMS
	}
	if a.ReconcileIntervalMS == 0 {
		a.ReconcileIntervalMS = defaultAuditReconcileMS
	}
	if a.WatchLimit == 0 {
		a.WatchLimit = defaultAuditWatchLimit
	}
	if a.RescueMarginBlocks == 0 {
		a.RescueMarginBlocks = defaultAuditRescueMargin
	}
	if a.LifecycleCapBlocks == 0 {
		a.LifecycleCapBlocks = defaultAuditLifecycleCap
	}
	if a.MaxKeyDirBytes == 0 {
		a.MaxKeyDirBytes = defaultAuditMaxKeyDirBytes
	}
	if a.MaxKeyDirTasks == 0 {
		a.MaxKeyDirTasks = defaultAuditMaxKeyDirTasks
	}
	if a.AdmissionBrakeBPS == 0 {
		a.AdmissionBrakeBPS = defaultAuditBrakeBPS
	}
	if a.ReservationGraceBlocks == 0 {
		a.ReservationGraceBlocks = defaultAuditReservationGrace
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
	if d.RescueMarginBlocks >= auditMaterialUploadWindowMax {
		return fmt.Errorf("audit_material.rescue_margin_blocks must stay below the 225-block upload window")
	}
	if d.LifecycleCapBlocks < minAuditLifecycleCapBlocks {
		return fmt.Errorf("audit_material.lifecycle_cap_blocks must cover the 192,825-block worst path")
	}
	if strings.TrimSpace(d.KeyServiceListen) == "" || strings.TrimSpace(d.KeyServiceEndpoint) == "" {
		return fmt.Errorf("audit_material needs key_service_listen and key_service_endpoint: a Task Builder that lost a key fetches it back from this Worker")
	}
	u, err := url.Parse(strings.TrimSpace(d.KeyServiceEndpoint))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("audit_material.key_service_endpoint must be an https URL with a host")
	}
	if (d.KeyServiceTLSCertFile == "") != (d.KeyServiceTLSKeyFile == "") {
		return fmt.Errorf("audit_material.key_service_tls_cert_file and key_service_tls_key_file go together")
	}
	if d.MaxKeyDirBytes < 0 || d.MaxKeyDirTasks < 0 || d.WatchLimit < 0 {
		return fmt.Errorf("audit_material limits must not be negative")
	}
	if d.AdmissionBrakeBPS > 10_000 {
		return fmt.Errorf("audit_material.admission_brake_bps must be at most 10000")
	}
	return nil
}
