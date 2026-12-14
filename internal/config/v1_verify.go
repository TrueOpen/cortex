package config

import (
	"fmt"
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
	// MaxConcurrent bounds the tasks recomputed at once.
	MaxConcurrent int `yaml:"max_concurrent"`
	// FetchRetry is how many failed material fetches, made at distinct chain
	// heights, come before a BUILDER_UNAVAILABLE report (unless the commit
	// deadline is near: see ReportAfterBlocks).
	FetchRetry int `yaml:"fetch_retry"`
	// ReportAfterBlocks is the least span, in blocks, between the first and
	// the last failed fetch before a report (a transient outage is not
	// reported). ReportMarginBlocks is how far before the seat's deadline a
	// report is sent whatever the count, so it lands in time.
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
	// MsgSubmitReferenceVerdict, which the chain takes only from the reference
	// Verifier's operator address, so ReferenceOperatorKeyRef names that key in
	// the signer (the only place an operator key is loaded by cortexd).
	Reference               bool   `yaml:"reference"`
	ReferenceOperatorKeyRef string `yaml:"reference_operator_key_ref"`
	// MaxBundleBytes bounds a downloaded envelope.
	MaxBundleBytes uint64 `yaml:"max_bundle_bytes"`
}

const (
	defaultV1VerifyMaxConcurrent  = 2
	defaultV1VerifyFetchRetry     = 4
	defaultV1VerifyReportAfter    = 6
	defaultV1VerifyReportMargin   = 15
	defaultV1VerifyRevealWarn     = 30
	defaultV1VerifyPollMS         = 2_000
	defaultV1VerifyReconcileMS    = 60_000
	defaultV1VerifyMaxBundleBytes = 256 << 20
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
	return v
}

// Validate checks the block only when it is enabled.
func (v V1VerifyConfig) Validate(txEnabled bool) error {
	if !v.Enabled {
		if v.Reference || strings.TrimSpace(v.ReferenceOperatorKeyRef) != "" {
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
	if v.Reference && strings.TrimSpace(v.ReferenceOperatorKeyRef) == "" {
		return fmt.Errorf("v1_verify.reference needs reference_operator_key_ref: the chain takes a reference verdict only from the operator address")
	}
	if !v.Reference && strings.TrimSpace(v.ReferenceOperatorKeyRef) != "" {
		return fmt.Errorf("v1_verify.reference_operator_key_ref is read only with v1_verify.reference")
	}
	return nil
}
