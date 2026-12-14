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
	if err := (V1VerifyConfig{Enabled: true, ReferenceOperatorKeyFile: "/k/op.json"}).Validate(true); err == nil {
		t.Fatal("an operator key without reference must be refused")
	}
	if err := (V1VerifyConfig{Enabled: true, Reference: true, ReferenceOperatorKeyFile: "k/op.json", ReferenceOperatorPasswordFile: "/k/pass"}).Validate(true); err == nil {
		t.Fatal("relative key paths must be refused")
	}
	if err := (V1VerifyConfig{Enabled: true, Reference: true, ReferenceOperatorKeyFile: "/k/op.json"}).Validate(true); err == nil {
		t.Fatal("the password file is required")
	}
	if err := (V1VerifyConfig{Enabled: true, ReportMarginBlocks: 2}).Validate(true); err == nil {
		t.Fatal("a report margin below 3 blocks must be refused")
	}
	if err := (V1VerifyConfig{Enabled: true, Reference: true, ReferenceOperatorKeyFile: "/k/op.json", ReferenceOperatorPasswordFile: "/k/pass"}).Validate(true); err != nil {
		t.Fatal(err)
	}
	if err := (V1VerifyConfig{Enabled: true}).ValidateWithGas(true, 250_000); err == nil {
		t.Fatal("a V1 Verifier with the default 250000 gas must be refused (its concluding reveal runs out)")
	}
	if err := (V1VerifyConfig{Enabled: true}).ValidateWithGas(true, MinV1VerifyGasLimit); err != nil {
		t.Fatal(err)
	}
	if err := (V1VerifyConfig{}).ValidateWithGas(true, 1); err != nil {
		t.Fatal("off: the gas limit is not V1's business")
	}
	d := (V1VerifyConfig{}).WithDefaults()
	if d.FetchRetry < 2 || d.ReportMarginBlocks < 3 || d.ReportAfterBlocks == 0 || d.MaxConcurrent == 0 {
		t.Fatalf("defaults %+v", d)
	}
}

// Round 1 问题 9: the local bundle limit defaults to the protocol's (1 GiB);
// the download RPC has a seconds-level default timeout.
func TestV1VerifyDefaults(t *testing.T) {
	d := V1VerifyConfig{}.WithDefaults()
	if d.MaxBundleBytes != 1<<30 || d.DownloadRPCTimeoutMS != 20_000 {
		t.Fatalf("defaults %+v", d)
	}
}
