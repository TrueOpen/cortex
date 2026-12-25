package config

import (
	"fmt"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/TrueOpen/wire/dispatch"
)

func TestD5FeatureSwitchesDefaultOffAndValidateBounds(t *testing.T) {
	cfg := defaults()
	if cfg.TaskExecution.AttachBillingTokenMetadata {
		t.Fatalf("AttachBillingTokenMetadata must default to false (off)")
	}
	if cfg.Diffusion.InlineOutputMaxBytes != 0 {
		t.Fatalf("InlineOutputMaxBytes must default to 0 (off), got %d", cfg.Diffusion.InlineOutputMaxBytes)
	}
	if cfg.Diffusion.EnforceASRPaidDurationCap {
		t.Fatalf("EnforceASRPaidDurationCap must default to false (off)")
	}

	// YAML decoding of D5 switches.
	var te TaskExecutionConfig
	if err := yaml.Unmarshal([]byte("attach_billing_token_metadata: true\n"), &te); err != nil {
		t.Fatalf("unmarshal TaskExecutionConfig: %v", err)
	}
	if !te.AttachBillingTokenMetadata {
		t.Fatalf("expected attach_billing_token_metadata=true from YAML")
	}

	var dc DiffusionConfig
	if err := yaml.Unmarshal([]byte("inline_output_max_bytes: 2097152\nenforce_asr_paid_duration_cap: true\n"), &dc); err != nil {
		t.Fatalf("unmarshal DiffusionConfig: %v", err)
	}
	if dc.InlineOutputMaxBytes != dispatch.RecommendedInlineOutputMaxBytes || !dc.EnforceASRPaidDurationCap {
		t.Fatalf("unexpected DiffusionConfig D5 values: %+v", dc)
	}
	if err := dc.Validate(); err != nil {
		t.Fatalf("expected valid 2 MiB inline_output_max_bytes when diffusion service_url is off: %v", err)
	}

	dc.InlineOutputMaxBytes = dispatch.MaxInlineOutputBytes + 1
	if err := dc.Validate(); err == nil {
		t.Fatalf("expected inline_output_max_bytes > %d to fail Validate()", dispatch.MaxInlineOutputBytes)
	}

	// Deployment environment variable & setDeploymentValue mappings.
	for envName, key := range map[string]string{
		"CORTEX_BILLING_ATTACH_TOKEN_METADATA": "billing_attach_token_metadata",
		"CORTEX_INLINE_OUTPUT_MAX_BYTES":       "inline_output_max_bytes",
		"CORTEX_INLINE_UPLOAD_MAX_MS":          "inline_upload_max_ms",
		"CORTEX_INLINE_UPLOAD_STALL_MS":        "inline_upload_stall_ms",
		"CORTEX_ASR_ENFORCE_PAID_DURATION_CAP": "asr_enforce_paid_duration_cap",
	} {
		if got := deploymentEnvironment[envName]; got != key {
			t.Fatalf("%s maps to %q, want %q", envName, got, key)
		}
	}
	if err := setDeploymentValue(&cfg, "billing_attach_token_metadata", "true"); err != nil || !cfg.TaskExecution.AttachBillingTokenMetadata {
		t.Fatalf("setDeploymentValue billing_attach_token_metadata: %v", err)
	}
	if err := setDeploymentValue(&cfg, "inline_output_max_bytes", fmt.Sprintf("%d", dispatch.RecommendedInlineOutputMaxBytes)); err != nil ||
		cfg.Diffusion.InlineOutputMaxBytes != dispatch.RecommendedInlineOutputMaxBytes {
		t.Fatalf("setDeploymentValue inline_output_max_bytes: %v", err)
	}
	if err := setDeploymentValue(&cfg, "asr_enforce_paid_duration_cap", "true"); err != nil || !cfg.Diffusion.EnforceASRPaidDurationCap {
		t.Fatalf("setDeploymentValue asr_enforce_paid_duration_cap: %v", err)
	}
}

func TestInlineUploadLimits(t *testing.T) {
	cfg := defaults()
	if cfg.Diffusion.InlineUploadMaxMS != 0 || cfg.Diffusion.InlineUploadStallMS != 0 {
		t.Fatal("unset limits must stay 0, the Worker's own defaults")
	}
	for key, get := range map[string]func() uint64{
		"inline_upload_max_ms":   func() uint64 { return cfg.Diffusion.InlineUploadMaxMS },
		"inline_upload_stall_ms": func() uint64 { return cfg.Diffusion.InlineUploadStallMS },
	} {
		if err := setDeploymentValue(&cfg, key, "7000"); err != nil || get() != 7000 {
			t.Fatalf("%s: %d, %v", key, get(), err)
		}
		if err := setDeploymentValue(&cfg, key, "soon"); err == nil {
			t.Fatalf("%s took a word", key)
		}
	}
	if err := cfg.Diffusion.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Diffusion.InlineUploadMaxMS = maxInlineUploadMS + 1
	if cfg.Diffusion.Validate() == nil {
		t.Fatal("a limit of more than a minute was accepted")
	}
}
