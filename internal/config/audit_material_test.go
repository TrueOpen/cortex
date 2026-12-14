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
	on := AuditMaterialConfig{Enabled: true, KeyServiceListen: ":8443", KeyServiceEndpoint: "https://worker.example:8443"}
	if err := on.Validate(false); err == nil {
		t.Fatal("audit_material without tx.enabled accepted")
	}
	if err := on.Validate(true); err != nil {
		t.Fatal(err)
	}
	d := on.WithDefaults()
	if d.KeyDir != "/mnt/trueopen-ramfs/audit-keys" || d.RescueMarginBlocks != 60 || d.LifecycleCapBlocks != 195_000 ||
		d.PollIntervalMS != 2000 || d.ReconcileIntervalMS != 300_000 || d.WatchLimit != 4096 ||
		d.MaxKeyDirBytes != 4<<30 || d.MaxKeyDirTasks != 20_000 || d.AdmissionBrakeBPS != 8000 {
		t.Fatalf("defaults %+v", d)
	}
	bad := map[string]AuditMaterialConfig{
		"margin at the upload window": {RescueMarginBlocks: 225},
		"short lifecycle cap":         {LifecycleCapBlocks: 100},
		"no key service listen":       {KeyServiceListen: " "},
		"no key service endpoint":     {KeyServiceEndpoint: " "},
		"plain http endpoint":         {KeyServiceEndpoint: "http://worker.example:8443"},
		"endpoint without host":       {KeyServiceEndpoint: "https:///keys"},
		"certificate without key":     {KeyServiceTLSCertFile: "/etc/c.pem"},
		"brake above 100%":            {AdmissionBrakeBPS: 10_001},
		"negative byte limit":         {MaxKeyDirBytes: -1},
	}
	for name, change := range bad {
		c := on
		if change.RescueMarginBlocks != 0 {
			c.RescueMarginBlocks = change.RescueMarginBlocks
		}
		if change.LifecycleCapBlocks != 0 {
			c.LifecycleCapBlocks = change.LifecycleCapBlocks
		}
		if change.KeyServiceListen != "" {
			c.KeyServiceListen = change.KeyServiceListen
		}
		if change.KeyServiceEndpoint != "" {
			c.KeyServiceEndpoint = change.KeyServiceEndpoint
		}
		c.KeyServiceTLSCertFile = change.KeyServiceTLSCertFile
		if change.AdmissionBrakeBPS != 0 {
			c.AdmissionBrakeBPS = change.AdmissionBrakeBPS
		}
		if change.MaxKeyDirBytes != 0 {
			c.MaxKeyDirBytes = change.MaxKeyDirBytes
		}
		if err := c.Validate(true); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	withCert := on
	withCert.KeyServiceTLSCertFile, withCert.KeyServiceTLSKeyFile = "/etc/c.pem", "/etc/k.pem"
	if err := withCert.Validate(true); err != nil {
		t.Fatalf("operator certificate: %v", err)
	}
}
