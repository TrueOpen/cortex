package config

import "testing"

func TestAuditMaterialIsOffByDefaultAndValidatedOnlyWhenOn(t *testing.T) {
	var zero Config
	if zero.AuditMaterial.Enabled {
		t.Fatal("audit_material must default to off")
	}
	if err := (AuditMaterialConfig{}).Validate(false); err != nil {
		t.Fatalf("off block validated: %v", err)
	}
	on := AuditMaterialConfig{Enabled: true}
	if err := on.Validate(false); err == nil {
		t.Fatal("audit_material without tx.enabled accepted")
	}
	if err := on.Validate(true); err != nil {
		t.Fatal(err)
	}
	d := on.WithDefaults()
	if d.KeyDir != "/mnt/trueopen-ramfs/audit-keys" || d.RescueMarginBlocks != 60 || d.LifecycleCapBlocks != 195_000 || d.KeyServiceListen != "" {
		t.Fatalf("defaults %+v", d)
	}
	if err := (AuditMaterialConfig{Enabled: true, RescueMarginBlocks: 225}).Validate(true); err == nil {
		t.Fatal("margin at the upload window accepted")
	}
	if err := (AuditMaterialConfig{Enabled: true, LifecycleCapBlocks: 100}).Validate(true); err == nil {
		t.Fatal("short lifecycle cap accepted")
	}
}
