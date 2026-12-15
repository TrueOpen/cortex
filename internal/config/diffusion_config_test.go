package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validWithDiffusion(t *testing.T, block string) string {
	t.Helper()
	body, err := os.ReadFile("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, append(body, []byte("\ndiffusion:\n"+block)...), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const diffusionBlock = `  service_url: http://127.0.0.1:8090
  registry_path: /etc/cortex/ivc/registry.json
  registry_sha256: ` + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + `
  state_dir: /var/lib/cortex/diffusion
  data_listen: 0.0.0.0:8095
  data_public_base_url: https://worker.example/ivc
  generate_timeout_ms: 600000
  opening_poll_ms: 3000
`

func TestDiffusionIsOffByDefault(t *testing.T) {
	cfg, err := LoadFileWithOverrides("testdata/valid.yaml", nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Diffusion != (DiffusionConfig{}) || cfg.Diffusion.Enabled() {
		t.Fatalf("diffusion %+v", cfg.Diffusion)
	}
}

func TestDiffusionFromYAML(t *testing.T) {
	cfg, err := LoadFileWithOverrides(validWithDiffusion(t, diffusionBlock), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Diffusion
	if !d.Enabled() || d.ServiceURL != "http://127.0.0.1:8090" || d.RegistryPath != "/etc/cortex/ivc/registry.json" ||
		d.StateDir != "/var/lib/cortex/diffusion" || d.DataListen != "0.0.0.0:8095" || d.DataPublicBaseURL != "https://worker.example/ivc" ||
		d.GenerateTimeoutMS != 600000 || d.OpeningPollMS != 3000 {
		t.Fatalf("diffusion %+v", d)
	}
}

// A half-configured diffusion Worker is refused at start-up: it would offer
// an image profile and then be unable to serve a sampled task's opening.
func TestDiffusionValuesAreChecked(t *testing.T) {
	for name, c := range map[string]struct{ from, to, want string }{
		"no registry":          {"  registry_path: /etc/cortex/ivc/registry.json\n", "", "registry_path"},
		"no registry hash":     {"  registry_sha256: " + strings.Repeat("a", 64) + "\n", "", "registry_sha256"},
		"a short hash":         {strings.Repeat("a", 64), strings.Repeat("a", 63), "registry_sha256"},
		"no state dir":         {"  state_dir: /var/lib/cortex/diffusion\n", "", "state_dir"},
		"no listen address":    {"  data_listen: 0.0.0.0:8095\n", "", "data_listen"},
		"no public base":       {"  data_public_base_url: https://worker.example/ivc\n", "", "data_public_base_url"},
		"a public base no URL": {"https://worker.example/ivc", "worker.example/ivc", "data_public_base_url"},
		"a service not http":   {"http://127.0.0.1:8090", "unix:///run/ivc.sock", "service_url"},
	} {
		block := strings.Replace(diffusionBlock, c.from, c.to, 1)
		if _, err := LoadFileWithOverrides(validWithDiffusion(t, block), nil); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v", name, err)
		}
	}
}

// diffusion.lora_dir is optional; when set it is an absolute path.
func TestDiffusionLoraDir(t *testing.T) {
	cfg, err := LoadFileWithOverrides(validWithDiffusion(t, diffusionBlock+"  lora_dir: /var/lib/cortex/loras\n"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Diffusion.LoraDir != "/var/lib/cortex/loras" {
		t.Fatalf("lora_dir %q", cfg.Diffusion.LoraDir)
	}
	for _, bad := range []string{"loras", "./loras", "' /var/lib/cortex/loras'"} {
		if _, err := LoadFileWithOverrides(validWithDiffusion(t, diffusionBlock+"  lora_dir: "+bad+"\n"), nil); err == nil ||
			!strings.Contains(err.Error(), "lora_dir") {
			t.Errorf("%s: error %v", bad, err)
		}
	}
}

func TestCheckerRegistryIsPinnedAsAPair(t *testing.T) {
	base := CheckerConfig{Program: "ivc", RegistryDir: "/r", WorkDir: "/w"}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	pinned := base
	pinned.RegistryFile, pinned.RegistrySHA256 = "/r/registry.json", strings.Repeat("ab", 32)
	if err := pinned.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]CheckerConfig{
		"a file without a hash": {Program: "ivc", RegistryDir: "/r", WorkDir: "/w", RegistryFile: "/r/registry.json"},
		"a hash without a file": {Program: "ivc", RegistryDir: "/r", WorkDir: "/w", RegistrySHA256: strings.Repeat("ab", 32)},
		"a short hash":          {Program: "ivc", RegistryDir: "/r", WorkDir: "/w", RegistryFile: "/r/x", RegistrySHA256: "ab"},
	} {
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func withDiffusionBlock(cfg Config) Config {
	cfg.Diffusion = DiffusionConfig{
		ServiceURL: "http://127.0.0.1:8090", RegistryPath: "/etc/cortex/ivc/registry.json",
		RegistrySHA256: strings.Repeat("a", 64), StateDir: "/var/lib/cortex/diffusion",
		DataListen: "0.0.0.0:8095", DataPublicBaseURL: "https://worker.example/ivc",
	}
	return cfg
}

// A node that serves only image and video profiles says so by leaving the
// text model service out: no transport, no endpoint. A diffusion block next
// to a transport is a mixed node, and a node with neither is still refused.
func TestDiffusionOnlyNeedsNoTextModelService(t *testing.T) {
	text := validRealConfig()
	if text.DiffusionOnly() {
		t.Fatal("a text node is diffusion-only")
	}
	mixed := withDiffusionBlock(validRealConfig())
	mixed.ModelManagement.Endpoint = "127.0.0.1:9090"
	if mixed.DiffusionOnly() {
		t.Fatal("a node with a diffusion block and a model transport is diffusion-only")
	}
	if err := mixed.Validate(); err != nil {
		t.Fatalf("mixed node: %v", err)
	}

	only := withDiffusionBlock(validRealConfig())
	only.ModelManagement.Transport, only.ModelManagement.Endpoint = "", ""
	if !only.DiffusionOnly() {
		t.Fatal("a diffusion block without a model transport is not diffusion-only")
	}
	if err := only.Validate(); err != nil {
		t.Fatalf("diffusion-only node refused: %v", err)
	}

	halfText := only
	halfText.ModelManagement.Endpoint = "127.0.0.1:9090"
	if err := halfText.Validate(); err == nil || !strings.Contains(err.Error(), "model_management.endpoint is set without model_management.transport") {
		t.Fatalf("an endpoint without a transport: error %v", err)
	}

	neither := validRealConfig()
	neither.ModelManagement.Transport, neither.ModelManagement.Endpoint = "", ""
	if err := neither.Validate(); err == nil || !strings.Contains(err.Error(), "model_management.transport") {
		t.Fatalf("a text node without a model transport: error %v", err)
	}
}

// The documented diffusion-only configuration leaves model_management.transport
// out. Written that way in YAML it must not pick up the text nodes' built-in
// default transport ("fake"); written explicitly, the transport still wins.
func TestDiffusionOnlyFromYAMLWithoutTransport(t *testing.T) {
	body, err := os.ReadFile("testdata/valid.yaml")
	if err != nil {
		t.Fatal(err)
	}
	write := func(transportLine string) string {
		text := strings.Replace(string(body), "  transport: fake\n", transportLine, 1)
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(text+"\ndiffusion:\n"+diffusionBlock), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	for name, c := range map[string]struct {
		line          string
		transport     string
		diffusionOnly bool
	}{
		"omitted":        {"  max_concurrency: 1\n", "", true},
		"explicit empty": {"  transport: \"\"\n", "", true},
		"explicit fake":  {"  transport: fake\n", "fake", false},
	} {
		cfg, err := LoadFileWithOverrides(write(c.line), nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cfg.ModelManagement.Transport != c.transport || cfg.DiffusionOnly() != c.diffusionOnly {
			t.Fatalf("%s: transport %q diffusion-only %v", name, cfg.ModelManagement.Transport, cfg.DiffusionOnly())
		}
	}
	// Without a diffusion block the default is unchanged.
	cfg, err := LoadFileWithOverrides("testdata/valid.yaml", nil)
	if err != nil || cfg.ModelManagement.Transport != "fake" {
		t.Fatalf("text node: transport %q err %v", cfg.ModelManagement.Transport, err)
	}
}

// more_checkers are read only next to verifier.audit.checker: a node that set
// them without checker.program would build no judge and ignore them without a
// word, so the configuration is refused.
func TestMoreCheckersNeedTheChecker(t *testing.T) {
	more := CheckerConfig{Program: "aud_exec.sh", RegistryDir: "/a", WorkDir: "/aw",
		RegistryFile: "/a/registry.json", RegistrySHA256: strings.Repeat("cd", 32)}
	for name, checker := range map[string]CheckerConfig{
		"no checker":                     {},
		"a checker without its program":  {RegistryDir: "/r", WorkDir: "/w", RegistryFile: "/r/registry.json", RegistrySHA256: strings.Repeat("ab", 32)},
		"a checker without its registry": {Program: "ivc", RegistryDir: "/r", WorkDir: "/w"},
	} {
		cfg := validRealConfig()
		cfg.Verifier.Audit.Enabled, cfg.Verifier.Audit.SpoolDir = true, t.TempDir()
		cfg.Verifier.Audit.Checker, cfg.Verifier.Audit.MoreCheckers = checker, []CheckerConfig{more}
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "more_checkers needs verifier.audit.checker") {
			t.Errorf("%s: %v", name, err)
		}
	}
	cfg := validRealConfig()
	cfg.Verifier.Audit.Enabled, cfg.Verifier.Audit.SpoolDir = true, t.TempDir()
	cfg.Verifier.Audit.Checker = CheckerConfig{Program: "ivc", RegistryDir: "/r", WorkDir: "/w",
		RegistryFile: "/r/registry.json", RegistrySHA256: strings.Repeat("ab", 32)}
	cfg.Verifier.Audit.MoreCheckers = []CheckerConfig{more}
	if err := cfg.Validate(); err != nil && strings.Contains(err.Error(), "more_checkers") {
		t.Errorf("a complete checker with more_checkers: %v", err)
	}
}

// The W-proportional generate bound reads its three keys and the block
// interval; a negative work factor is refused.
func TestDiffusionGenerateTimeoutKeys(t *testing.T) {
	block := strings.Replace(diffusionBlock, "  generate_timeout_ms: 600000\n",
		"  generate_timeout_base_ms: 900000\n  generate_timeout_work_factor: 2.5\n  generate_queue_wait_ms: 3600000\n  block_interval_ms: 800\n", 1)
	cfg, err := LoadFileWithOverrides(validWithDiffusion(t, block), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := cfg.Diffusion
	if d.GenerateTimeoutMS != 0 || d.GenerateTimeoutBaseMS != 900000 || d.GenerateTimeoutWorkFactor != 2.5 ||
		d.GenerateQueueWaitMS != 3600000 || d.BlockIntervalMS != 800 {
		t.Fatalf("diffusion %+v", d)
	}
	bad := strings.Replace(block, "2.5", "-1", 1)
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, bad), nil); err == nil || !strings.Contains(err.Error(), "generate_timeout_work_factor") {
		t.Fatalf("a negative work factor: %v", err)
	}
}

// Package C round 6: the V1 Verifier path judges step-sampled tasks with
// verifier.audit.checker, without the pre-V1 panel duty; neither on refuses
// the checker as before.
func TestCheckerIsReadByTheV1VerifierPath(t *testing.T) {
	checker := CheckerConfig{Program: "ivc", RegistryDir: "/r", WorkDir: "/w",
		RegistryFile: "/r/registry.json", RegistrySHA256: strings.Repeat("ab", 32)}
	cfg := validRealConfig()
	cfg.Verifier.Audit.Checker = checker
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "step checker is only read") {
		t.Fatalf("a checker with no duty that reads it: %v", err)
	}
	cfg.V1Verify.Enabled = true
	if err := cfg.Validate(); err != nil && strings.Contains(err.Error(), "step checker is only read") {
		t.Fatalf("a V1 Verifier reads the checker: %v", err)
	}
}

func TestDiffusionMM7LoopbackValidation(t *testing.T) {
	mm7Block := `  service_url: http://127.0.0.1:18090
  mm7_loopback: true
  registry_path: /etc/cortex/ivc/registry.json
  registry_sha256: ` + strings.Repeat("a", 64) + `
  state_dir: /var/lib/cortex/diffusion
  mm7_loopback_secret_file: /etc/cortex/ivc/loopback.secret
  mm7_lora_catalog_path: /etc/cortex/ivc/lora_catalog.yaml
`
	cfg, err := LoadFileWithOverrides(validWithDiffusion(t, mm7Block), nil)
	if err != nil {
		t.Fatalf("valid mm7_loopback config: %v", err)
	}
	if !cfg.Diffusion.MM7Loopback || cfg.Diffusion.MM7LoopbackSecretFile != "/etc/cortex/ivc/loopback.secret" {
		t.Fatalf("unexpected mm7 diffusion config: %+v", cfg.Diffusion)
	}

	// Non-loopback and DNS hostname service_url values must be rejected in mm7_loopback mode.
	for _, badURL := range []string{
		"http://203.0.113.10:18090",
		"http://192.168.1.50:18090",
		"http://worker.example.com:18090",
		"http://localhost:18090",
	} {
		bad := strings.Replace(mm7Block, "http://127.0.0.1:18090", badURL, 1)
		if _, err := LoadFileWithOverrides(validWithDiffusion(t, bad), nil); err == nil {
			t.Fatalf("mm7_loopback accepted untrusted service_url %q", badURL)
		}
	}

	// Explicit mm7_allowed_cidrs permits an isolated Docker bridge IP.
	dockerBridge := strings.Replace(mm7Block, "http://127.0.0.1:18090", "http://172.17.0.1:18090\n  mm7_allowed_cidrs: 172.17.0.1/32", 1)
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, dockerBridge), nil); err != nil {
		t.Fatalf("mm7_allowed_cidrs Docker bridge IP refused: %v", err)
	}

	// Per-model loopback URL mapping (R3-12 M-1) keeps DiffusionConfig comparable and rejects untrusted URLs.
	withModelURLs := mm7Block + "  mm7_model_service_urls:\n    flux-dev-fp8: http://127.0.0.1:8001\n    piper-zh-cn-huayan: http://127.0.0.1:8010\n"
	cfgMapped, err := LoadFileWithOverrides(validWithDiffusion(t, withModelURLs), nil)
	if err != nil {
		t.Fatalf("valid mm7_model_service_urls: %v", err)
	}
	if cfgMapped.Diffusion == (DiffusionConfig{}) {
		t.Fatal("expected non-zero comparable DiffusionConfig")
	}
	entries, err := cfgMapped.Diffusion.MM7ModelServiceURLs.Entries()
	if err != nil || entries["flux-dev-fp8"] != "http://127.0.0.1:8001" || entries["piper-zh-cn-huayan"] != "http://127.0.0.1:8010" {
		t.Fatalf("unexpected mm7_model_service_urls entries: %v err=%v", entries, err)
	}
	badModelURLs := mm7Block + "  mm7_model_service_urls:\n    flux-dev-fp8: http://203.0.113.99:8001\n"
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, badModelURLs), nil); err == nil {
		t.Fatal("expected non-loopback mm7_model_service_urls entry to fail validation")
	}
}
