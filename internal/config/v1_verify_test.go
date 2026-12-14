package config

import "testing"

func TestV1VerifyValidate(t *testing.T) {
	if err := (V1VerifyConfig{}).Validate(false); err != nil {
		t.Fatalf("off must pass: %v", err)
	}
	if err := (V1VerifyConfig{Reference: true}).Validate(true); err == nil {
		t.Fatal("reference without enabled must be refused")
	}
	if err := (V1VerifyConfig{Enabled: true}).Validate(false); err == nil {
		t.Fatal("a V1 Verifier submits its own transactions: tx.enabled is required")
	}
	if err := (V1VerifyConfig{Enabled: true, Reference: true}).Validate(true); err == nil {
		t.Fatal("reference needs the operator key ref")
	}
	if err := (V1VerifyConfig{Enabled: true, ReferenceOperatorKeyRef: "op.json"}).Validate(true); err == nil {
		t.Fatal("an operator key without reference must be refused")
	}
	if err := (V1VerifyConfig{Enabled: true, ReportMarginBlocks: 2}).Validate(true); err == nil {
		t.Fatal("a report margin below 3 blocks must be refused")
	}
	if err := (V1VerifyConfig{Enabled: true, Reference: true, ReferenceOperatorKeyRef: "op.json"}).Validate(true); err != nil {
		t.Fatal(err)
	}
	d := (V1VerifyConfig{}).WithDefaults()
	if d.FetchRetry < 2 || d.ReportMarginBlocks < 3 || d.ReportAfterBlocks == 0 || d.MaxConcurrent == 0 {
		t.Fatalf("defaults %+v", d)
	}
}
