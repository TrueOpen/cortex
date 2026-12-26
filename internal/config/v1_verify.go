package config

import (
	"fmt"
	"path/filepath"
	"strings"
)

// V1VerifyConfig is the Verifier side of the V1 protocol (off-chain wiring
// package C): a node locked to the Verifier role, or a registered reference
// Verifier, finds the panel seats it was drawn for on the chain itself, fetches
// the locked audit material from the holding Task Builder, checks it,
// recomputes, commits and reveals (schema_version 4), and reports material it
// cannot get. Off, the node starts nothing for it.
type V1VerifyConfig struct {
	Enabled bool `yaml:"enabled"`
	// MaxConcurrent bounds the tasks recomputed at once. Downloads have
	// their own bounds: MaxDownloads in all, MaxDownloadsPerHolder from one
	// holding Task Builder, so a holder that stalls holds up only its own
	// tasks (package C round 2, N2).
	MaxConcurrent         int `yaml:"max_concurrent"`
	MaxDownloads          int `yaml:"max_downloads"`
	MaxDownloadsPerHolder int `yaml:"max_downloads_per_holder"`
	// FetchRetry and ReportAfterBlocks are kept for configuration
	// compatibility and no longer used: a download that fails in transport
	// is retried until ReportMarginBlocks before the seat's deadline and only
	// then reported; a material that fails a check against the chain is
	// reported at once (package C round 1, 问题 9). Every download attempt
	// ends at the deadline less ReportMarginBlocks, so a stalled holder
	// still leaves time for the report to land.
	FetchRetry         int    `yaml:"fetch_retry"`
	ReportAfterBlocks  uint64 `yaml:"report_after_blocks"`
	ReportMarginBlocks uint64 `yaml:"report_margin_blocks"`
	// RevealWarnBlocks: a commit not yet revealed this close to the verify
	// deadline is logged as an alarm.
	RevealWarnBlocks uint64 `yaml:"reveal_warn_blocks"`
	// PollIntervalMS spaces the passes over the open seats; ReconcileIntervalMS
	// the full pass over every stored record against the chain.
	PollIntervalMS      int `yaml:"poll_interval_ms"`
	ReconcileIntervalMS int `yaml:"reconcile_interval_ms"`
	// Reference makes this node act for the reference group of the models and
	// environment classes the chain registered it for: it submits
	// MsgSubmitReferenceVerdict. When ReferenceOperatorKeyFile and
	// ReferenceOperatorPasswordFile are configured (0600 regular files) and
	// ReferenceVerdictUseServiceKey is false, verdicts are signed with that
	// operator key for backward compatibility. When the operator key files are
	// omitted or ReferenceVerdictUseServiceKey is true, verdicts are signed
	// directly with this node's active hot Cortex service key.
	Reference                     bool   `yaml:"reference"`
	ReferenceOperatorKeyFile      string `yaml:"reference_operator_key_file"`
	ReferenceOperatorPasswordFile string `yaml:"reference_operator_password_file"`
	ReferenceVerdictUseServiceKey bool   `yaml:"reference_verdict_use_service_key"`
	// MaxBundleBytes bounds a downloaded envelope; the default is the
	// protocol's limit (auditmaterial.MaxEnvelopeBytes, 1 GiB). A smaller value
	// makes a larger material this node's own fault (never reported).
	MaxBundleBytes uint64 `yaml:"max_bundle_bytes"`
	// DownloadRPCTimeoutMS bounds the GetAuditDownloadURL call.
	DownloadRPCTimeoutMS int `yaml:"download_rpc_timeout_ms"`
	// DownloadHosts limits the holder's presigned download address to these
	// hosts (a host, or ".suffix" for a domain); empty allows any public
	// host. AllowPrivateDownloadHosts admits private, loopback and link-local
	// addresses (a dev stack only).
	DownloadHosts             []string `yaml:"download_hosts"`
	AllowPrivateDownloadHosts bool     `yaml:"allow_private_download_hosts"`
	// BillingSpecDir holds the billing template spec files of the served
	// models (the files the Task Builders load,
	// dispatch.LoadBillingTemplateSpecsFromDir). Without a model's spec the
	// generated-token check of the billing check is skipped.
	BillingSpecDir string `yaml:"billing_spec_dir"`
	// ChatTemplateFiles maps a model id (64 hex) to the chat template this
	// node's engine renders it with, for an engine started with its own
	// template (vLLM --chat-template); otherwise the template is the
	// manifest-pinned file. A text profile whose template cannot be read, or
	// reads the clock, is not judgeable (package C round 5).
	ChatTemplateFiles map[string]string `yaml:"chat_template_files"`
	// LocalLoraDir is an optional absolute path to a local whitelisted LoRA directory
	// (<sha256>.safetensors) checked before Builder LoRA stores during step recompute.
	LocalLoraDir string `yaml:"local_lora_dir"`
	// LocalLoraCatalogPath is an optional absolute path to lora_catalog.yaml
	// mapping LoRA SHA-256 digests to local whitelisted .safetensors files.
	LocalLoraCatalogPath string `yaml:"local_lora_catalog_path"`
	// LocalVoiceRefDir is an optional absolute path to local preset voice reference
	// files forwarded via TRUEOPEN_VOICE_REF_DIR to MM7 speech step checkers.
	LocalVoiceRefDir string `yaml:"local_voice_ref_dir"`
}

const (
	defaultV1VerifyMaxConcurrent  = 2
	defaultV1VerifyFetchRetry     = 4
	defaultV1VerifyReportAfter    = 6
	defaultV1VerifyReportMargin   = 15
	defaultV1VerifyRevealWarn     = 30
	defaultV1VerifyPollMS         = 2_000
	defaultV1VerifyReconcileMS    = 60_000
	defaultV1VerifyMaxBundleBytes = 1 << 30
	defaultV1VerifyRPCTimeoutMS   = 20_000
)

// WithDefaults fills the unset fields.
func (v V1VerifyConfig) WithDefaults() V1VerifyConfig {
	if v.MaxConcurrent <= 0 {
		v.MaxConcurrent = defaultV1VerifyMaxConcurrent
	}
	if v.FetchRetry <= 0 {
		v.FetchRetry = defaultV1VerifyFetchRetry
	}
	if v.ReportAfterBlocks == 0 {
		v.ReportAfterBlocks = defaultV1VerifyReportAfter
	}
	if v.ReportMarginBlocks == 0 {
		v.ReportMarginBlocks = defaultV1VerifyReportMargin
	}
	if v.RevealWarnBlocks == 0 {
		v.RevealWarnBlocks = defaultV1VerifyRevealWarn
	}
	if v.PollIntervalMS <= 0 {
		v.PollIntervalMS = defaultV1VerifyPollMS
	}
	if v.ReconcileIntervalMS <= 0 {
		v.ReconcileIntervalMS = defaultV1VerifyReconcileMS
	}
	if v.MaxBundleBytes == 0 {
		v.MaxBundleBytes = defaultV1VerifyMaxBundleBytes
	}
	if v.DownloadRPCTimeoutMS <= 0 {
		v.DownloadRPCTimeoutMS = defaultV1VerifyRPCTimeoutMS
	}
	return v
}

// MinV1VerifyGasLimit is the least tx.gas_limit of a V1 Verifier. The
// reveal that completes a panel concludes the audit and pays it in the same
// transaction, and the reference verdict concludes it too: both ran out of
// gas at 250000 in the package C real-chain run (251394 and 250818 used),
// and a reveal that never lands is a commit left unrevealed (a slash).
const MinV1VerifyGasLimit = 1_000_000

// Validate checks the block only when it is enabled.
func (v V1VerifyConfig) Validate(txEnabled bool) error {
	return v.validate(txEnabled, MinV1VerifyGasLimit)
}

// ValidateWithGas is Validate with the configured tx.gas_limit checked.
func (v V1VerifyConfig) ValidateWithGas(txEnabled bool, gasLimit uint64) error {
	if err := v.validate(txEnabled, gasLimit); err != nil {
		return err
	}
	if v.Enabled && gasLimit < MinV1VerifyGasLimit {
		return fmt.Errorf("v1_verify needs tx.gas_limit >= %d: a reveal or reference verdict that concludes a panel needs more than the default", MinV1VerifyGasLimit)
	}
	return nil
}

func (v V1VerifyConfig) validate(txEnabled bool, _ uint64) error {
	if !v.Enabled {
		if v.Reference || v.referenceKeyConfigured() || v.ReferenceVerdictUseServiceKey {
			return fmt.Errorf("v1_verify.reference needs v1_verify.enabled")
		}
		return nil
	}
	if !txEnabled {
		return fmt.Errorf("v1_verify needs tx.enabled: a V1 Verifier submits its own commits, reveals and reports (no Task Builder relays them)")
	}
	d := v.WithDefaults()
	if d.ReportMarginBlocks < 3 {
		return fmt.Errorf("v1_verify.report_margin_blocks must leave at least 3 blocks for the report to land")
	}
	if !v.Reference && (v.referenceKeyConfigured() || v.ReferenceVerdictUseServiceKey) {
		return fmt.Errorf("v1_verify.reference_operator_key_file, _password_file and reference_verdict_use_service_key are read only with v1_verify.reference")
	}
	if v.Reference && !v.ReferenceVerdictUseServiceKey && v.referenceKeyConfigured() {
		if strings.TrimSpace(v.ReferenceOperatorKeyFile) == "" || strings.TrimSpace(v.ReferenceOperatorPasswordFile) == "" {
			return fmt.Errorf("v1_verify.reference needs both reference_operator_key_file and reference_operator_password_file when configuring an operator key")
		}
		if !filepath.IsAbs(v.ReferenceOperatorKeyFile) || !filepath.IsAbs(v.ReferenceOperatorPasswordFile) {
			return fmt.Errorf("v1_verify.reference_operator_key_file and _password_file must be absolute paths")
		}
	}
	for name, pathVal := range map[string]string{
		"local_lora_dir":          v.LocalLoraDir,
		"local_lora_catalog_path": v.LocalLoraCatalogPath,
		"local_voice_ref_dir":     v.LocalVoiceRefDir,
	} {
		if pathVal != "" && (strings.TrimSpace(pathVal) != pathVal || !filepath.IsAbs(pathVal)) {
			return fmt.Errorf("v1_verify.%s must be an absolute path, got %q", name, pathVal)
		}
	}
	return nil
}

func (v V1VerifyConfig) referenceKeyConfigured() bool {
	return strings.TrimSpace(v.ReferenceOperatorKeyFile) != "" || strings.TrimSpace(v.ReferenceOperatorPasswordFile) != ""
}

// UseServiceKeyForReferenceVerdict reports whether reference verdicts should be
// signed with the hot Cortex service key rather than a local operator keystore.
func (v V1VerifyConfig) UseServiceKeyForReferenceVerdict() bool {
	return v.Reference && (v.ReferenceVerdictUseServiceKey || !v.referenceKeyConfigured())
}
