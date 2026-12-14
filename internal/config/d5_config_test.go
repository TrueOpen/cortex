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
