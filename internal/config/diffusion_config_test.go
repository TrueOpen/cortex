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
	mtlsBlock := `  service_url: https://127.0.0.1:18090
  mm7_loopback: true
  registry_path: /etc/cortex/ivc/registry.json
  registry_sha256: ` + strings.Repeat("a", 64) + `
  state_dir: /var/lib/cortex/diffusion
  mm7_loopback_secret_file: /etc/cortex/ivc/loopback.secret
  mm7_lora_catalog_path: /etc/cortex/ivc/lora_catalog.yaml
  mm7_mtls_ca_file: /etc/cortex/ivc/mtls/ca.pem
  mm7_mtls_pubkey_hash: ` + strings.Repeat("b", 64) + `
  mm7_mtls_client_cert_file: /etc/cortex/ivc/mtls/client.pem
  mm7_mtls_client_key_file: /etc/cortex/ivc/mtls/client.key
  mm7_mtls_server_name: mm7-worker.internal
`
	cfg, err := LoadFileWithOverrides(validWithDiffusion(t, mtlsBlock), nil)
	if err != nil {
		t.Fatalf("valid mTLS mm7_loopback config: %v", err)
	}
	if !cfg.Diffusion.MM7Loopback || cfg.Diffusion.MM7LoopbackSecretFile != "/etc/cortex/ivc/loopback.secret" ||
		cfg.Diffusion.MM7MTLSPubkeyHash != strings.Repeat("b", 64) {
		t.Fatalf("unexpected mm7 diffusion config: %+v", cfg.Diffusion)
	}

	// Plain HTTP without mTLS must be rejected by default (F-2 / H-3).
	plainWithoutEscape := `  service_url: http://127.0.0.1:18090
  mm7_loopback: true
  registry_path: /etc/cortex/ivc/registry.json
  registry_sha256: ` + strings.Repeat("a", 64) + `
  state_dir: /var/lib/cortex/diffusion
  mm7_loopback_secret_file: /etc/cortex/ivc/loopback.secret
  mm7_lora_catalog_path: /etc/cortex/ivc/lora_catalog.yaml
`
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, plainWithoutEscape), nil); err == nil ||
		!strings.Contains(err.Error(), "mTLS") {
		t.Fatalf("expected plain HTTP mm7_loopback without escape hatch to fail mTLS validation, got %v", err)
	}

	// Missing mm7_mtls_pubkey_hash must be rejected.
	noPin := strings.Replace(mtlsBlock, "  mm7_mtls_pubkey_hash: "+strings.Repeat("b", 64)+"\n", "", 1)
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, noPin), nil); err == nil ||
		!strings.Contains(err.Error(), "mm7_mtls_pubkey_hash") {
		t.Fatalf("expected missing mm7_mtls_pubkey_hash to fail validation, got %v", err)
	}

	// Explicit test-only escape hatch permits plain HTTP in fake/integration mode,
	// and is hard-rejected in real mode!
	mm7TestPlainBlock := plainWithoutEscape + "  mm7_allow_insecure_plain_http_for_tests: true\n"
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, mm7TestPlainBlock), nil); err != nil {
		t.Fatalf("fake-mode mm7_allow_insecure_plain_http_for_tests refused: %v", err)
	}
	realCfg := validRealConfig()
	realCfg.ModelManagement.Transport, realCfg.ModelManagement.Endpoint = "", ""
	realCfg.Diffusion = DiffusionConfig{
		ServiceURL:                        "http://127.0.0.1:18090",
		MM7Loopback:                       true,
		MM7AllowInsecurePlainHTTPForTests: true,
		RegistryPath:                      "/etc/cortex/ivc/registry.json",
		RegistrySHA256:                    strings.Repeat("a", 64),
		StateDir:                          "/var/lib/cortex/diffusion",
		MM7LoopbackSecretFile:             "/etc/cortex/ivc/loopback.secret",
	}
	if err := realCfg.Validate(); err == nil || !strings.Contains(err.Error(), "mm7_allow_insecure_plain_http_for_tests must be false in real mode") {
		t.Fatalf("expected real mode to hard-reject mm7_allow_insecure_plain_http_for_tests, got %v", err)
	}

	// Non-loopback and DNS hostname service_url values must be rejected in mm7_loopback mode.
	for _, badURL := range []string{
		"https://203.0.113.10:18090",
		"https://192.168.1.50:18090",
		"https://worker.example.com:18090",
		"https://localhost:18090",
	} {
		bad := strings.Replace(mtlsBlock, "https://127.0.0.1:18090", badURL, 1)
		if _, err := LoadFileWithOverrides(validWithDiffusion(t, bad), nil); err == nil {
			t.Fatalf("mm7_loopback accepted untrusted service_url %q", badURL)
		}
	}

	// Explicit mm7_allowed_cidrs permits an isolated Docker bridge IP over mTLS https://.
	dockerBridge := strings.Replace(mtlsBlock, "https://127.0.0.1:18090", "https://172.17.0.1:18090\n  mm7_allowed_cidrs: 172.17.0.1/32", 1)
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, dockerBridge), nil); err != nil {
		t.Fatalf("mm7_allowed_cidrs Docker bridge IP refused: %v", err)
	}

	// Per-model loopback URL mapping (R3-12 M-1) keeps DiffusionConfig comparable and requires https:// + loopback.
	withModelURLs := mtlsBlock + "  mm7_model_service_urls:\n    flux-dev-fp8: https://127.0.0.1:8001\n    piper-zh-cn-huayan: https://127.0.0.1:8010\n"
	cfgMapped, err := LoadFileWithOverrides(validWithDiffusion(t, withModelURLs), nil)
	if err != nil {
		t.Fatalf("valid mm7_model_service_urls: %v", err)
	}
	if cfgMapped.Diffusion == (DiffusionConfig{}) {
		t.Fatal("expected non-zero comparable DiffusionConfig")
	}
	entries, err := cfgMapped.Diffusion.MM7ModelServiceURLs.Entries()
	if err != nil || entries["flux-dev-fp8"] != "https://127.0.0.1:8001" || entries["piper-zh-cn-huayan"] != "https://127.0.0.1:8010" {
		t.Fatalf("unexpected mm7_model_service_urls entries: %v err=%v", entries, err)
	}
	plainModelURLs := mtlsBlock + "  mm7_model_service_urls:\n    flux-dev-fp8: http://127.0.0.1:8001\n"
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, plainModelURLs), nil); err == nil {
		t.Fatal("expected plain HTTP mm7_model_service_urls entry under mTLS to fail validation")
	}
	badModelURLs := mtlsBlock + "  mm7_model_service_urls:\n    flux-dev-fp8: https://203.0.113.99:8001\n"
	if _, err := LoadFileWithOverrides(validWithDiffusion(t, badModelURLs), nil); err == nil {
		t.Fatal("expected non-loopback mm7_model_service_urls entry to fail validation")
	}
}

// TestP1LaunchCortexdExampleConfigsKnownFields parses full realistic real-mode
// cortexd YAML configurations for 1 P1 MM7 Worker and 3 Reference Verifiers
// through LoadFileWithOverrides (which sets yaml.Decoder.KnownFields(true) and
// runs Config.Validate()), guarding against any invalid or unknown YAML keys (F-2 / H-3).
func TestP1LaunchCortexdExampleConfigsKnownFields(t *testing.T) {
	const modelID = "c2e5065e9dda862ec6970d2c54765ad9414f22fe7ae82cf94dae6825828129c1"
	const regSHA = "7a1d28c25400865d410953c51f5ef5bf3a9668ef772f65cb45318bd5bd198229"
	const spkiSHA = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	workerYAML := `mode: real
chain_id: trueopen-localnet-1
admin:
  uds_path: /run/cortex/worker/admin.sock
model_management:
  max_concurrency: 1
node:
  rpc_endpoint: http://127.0.0.1:26657
  rest_endpoint: http://127.0.0.1:1317
keeper:
  api_url: https://keeper.devnet.trueopen.xyz
  poll_interval_ms: 1000
  max_lag_blocks: 20
  read_behind_blocks: 1
task_execution:
  input_resolver: nexus
  retry_delay_ms: 5000
  max_retry_delay_ms: 60000
  max_retry_attempts: 12
artifacts:
  root: /var/lib/cortex/worker/artifacts
  retention_policy_version: retention-v1
  minimum_retention_blocks: 100800
store:
  path: /var/lib/cortex/worker/store.db
signer:
  uri: file:///etc/cortex/worker/service_keys.json
  password_file: /etc/cortex/worker/service_keys.password
local_identity:
  operator_address: trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe
  service_key_ref: worker-service-key-1
  model_service_id: illustrious-xl-p1-worker-1
  supported_model_profiles:
    - ` + modelID + `@1=diffusion_image_v1
tx:
  enabled: true
  fee_denom: utrueopen
  gas_limit: 500000
  gas_price: "0.025"
  max_fee_amount: 50000
  max_attempts: 3
  poll_attempts: 20
health:
  bind: 127.0.0.1:18081
dispatch:
  builders:
    - trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe
    - trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man
  evidence_retention_blocks: 201600
  handraise:
    heartbeat_ms: 10000
    ttl_ms: 30000
    min_change_interval_ms: 500
  min_price_bid:
    "` + modelID + `@1": 1000
  stream:
    keepalive_ms: 15000
    max_missed: 3
  receipt_rescue_margin_blocks: 5
  omission:
    roster_grace_blocks: 20
    challenge_margin_blocks: 5
diffusion:
  service_url: https://127.0.0.1:18443
  mm7_loopback: true
  mm7_allowed_cidrs: 172.28.0.0/16
  registry_path: /etc/cortex/ivc/registry.json
  registry_sha256: ` + regSHA + `
  state_dir: /var/lib/cortex/worker/diffusion
  mm7_loopback_secret_file: /etc/cortex/worker/loopback.secret
  mm7_bearer_token_file: /etc/cortex/worker/worker_bearer.token
  mm7_lora_catalog_path: /etc/cortex/ivc/lora_catalog.yaml
  mm7_mtls_ca_file: /etc/cortex/worker/mtls/ca.pem
  mm7_mtls_pubkey_hash: ` + spkiSHA + `
  mm7_mtls_client_cert_file: /etc/cortex/worker/mtls/client.pem
  mm7_mtls_client_key_file: /etc/cortex/worker/mtls/client.key
  mm7_mtls_server_name: mm7-worker.internal
  generate_timeout_ms: 360000
  opening_poll_ms: 2000
audit_material:
  enabled: true
  key_dir: /mnt/trueopen-ramfs/audit-keys
  key_service_listen: 0.0.0.0:19443
  key_service_endpoint: https://worker-p1.devnet.trueopen.xyz:19443
  poll_interval_ms: 2000
  rescue_margin_blocks: 60
`
	workerCfg, err := LoadFileWithOverrides(writeConfig(t, workerYAML), nil)
	if err != nil {
		t.Fatalf("P1 Worker YAML failed KnownFields/Validate: %v", err)
	}
	if !workerCfg.DiffusionOnly() || !workerCfg.Diffusion.MM7Loopback || !workerCfg.AuditMaterial.Enabled {
		t.Fatalf("unexpected parsed P1 Worker config: diffusionOnly=%v mm7=%v auditMat=%v",
			workerCfg.DiffusionOnly(), workerCfg.Diffusion.MM7Loopback, workerCfg.AuditMaterial.Enabled)
	}

	// Plain HTTP or mm7_allow_insecure_plain_http_for_tests in real mode Worker YAML must fail!
	plainWorkerYAML := strings.Replace(workerYAML, "https://127.0.0.1:18443", "http://127.0.0.1:18443\n  mm7_allow_insecure_plain_http_for_tests: true", 1)
	if _, err := LoadFileWithOverrides(writeConfig(t, plainWorkerYAML), nil); err == nil {
		t.Fatal("expected real-mode Worker YAML with plain HTTP / escape hatch to be rejected")
	}

	refOperators := []string{
		"trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe",
		"trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man",
		"trueopen1n76x6eelp8s6nx737vnmp29rdme7peaypql50k",
	}
	for i, opAddr := range refOperators {
		seat := string(rune('1' + i))
		refYAML := `mode: real
chain_id: trueopen-localnet-1
admin:
  uds_path: /run/cortex/ref-verifier-` + seat + `/admin.sock
node:
  rpc_endpoint: http://127.0.0.1:26657
  rest_endpoint: http://127.0.0.1:1317
keeper:
  api_url: https://keeper.devnet.trueopen.xyz
  poll_interval_ms: 1000
  max_lag_blocks: 20
  read_behind_blocks: 1
task_execution:
  input_resolver: nexus
  retry_delay_ms: 5000
  max_retry_delay_ms: 60000
  max_retry_attempts: 12
artifacts:
  root: /var/lib/cortex/ref-verifier-` + seat + `/artifacts
  retention_policy_version: retention-v1
  minimum_retention_blocks: 100800
store:
  path: /var/lib/cortex/ref-verifier-` + seat + `/store.db
signer:
  uri: file:///etc/cortex/ref-verifier-` + seat + `/service_keys.json
  password_file: /etc/cortex/ref-verifier-` + seat + `/service_keys.password
local_identity:
  operator_address: ` + opAddr + `
  service_key_ref: ref-verifier-` + seat + `-service-key
  supported_model_profiles:
    - ` + modelID + `@1=diffusion_image_v1
tx:
  enabled: true
  fee_denom: utrueopen
  gas_limit: 1500000
  gas_price: "0.025"
  max_fee_amount: 100000
  max_attempts: 3
  poll_attempts: 20
health:
  bind: 127.0.0.1:1818` + seat + `
dispatch:
  builders:
    - trueopen1crqu9s7ychrv0jxfet9uenwwelgdr5knutsmxe
    - trueopen1wltmkp6cpvulh9ya7z0hhw0cpgwsvsdccd5man
  evidence_retention_blocks: 201600
  handraise:
    heartbeat_ms: 10000
    ttl_ms: 30000
    min_change_interval_ms: 500
  min_price_bid:
    "` + modelID + `@1": 1000
  stream:
    keepalive_ms: 15000
    max_missed: 3
  receipt_rescue_margin_blocks: 5
  omission:
    roster_grace_blocks: 20
    challenge_margin_blocks: 5
verifier:
  audit:
    enabled: true
    only: true
    spool_dir: /var/lib/cortex/ref-verifier-` + seat + `/spool
    checker:
      program: /usr/bin/python3
      args:
        - /opt/trueopen/worker/scripts/embedded_verify_cli.py
        - --uds
        - /run/trueopen/ivc/verify.sock
      registry_dir: /etc/cortex/ivc
      work_dir: /var/lib/cortex/ref-verifier-` + seat + `/work
      registry_file: /etc/cortex/ivc/registry.json
      registry_sha256: ` + regSHA + `
v1_verify:
  enabled: true
  reference: true
  reference_operator_key_file: /etc/cortex/ref-verifier-` + seat + `/operator.keystore.json
  reference_operator_password_file: /etc/cortex/ref-verifier-` + seat + `/operator.password
  max_concurrent: 2
  poll_interval_ms: 2000
  local_lora_dir: /opt/trueopen/loras
  local_lora_catalog_path: /etc/cortex/ivc/lora_catalog.yaml
`
		refCfg, rErr := LoadFileWithOverrides(writeConfig(t, refYAML), nil)
		if rErr != nil {
			t.Fatalf("Ref Verifier %s YAML failed KnownFields/Validate: %v", seat, rErr)
		}
		if !refCfg.AuditOnly() || !refCfg.V1Verify.Enabled || !refCfg.V1Verify.Reference {
			t.Fatalf("unexpected Ref Verifier %s config: auditOnly=%v v1=%+v", seat, refCfg.AuditOnly(), refCfg.V1Verify)
		}
		// Mis-nested verifier.checker (instead of verifier.audit.checker) must fail KnownFields(true)!
		badNest := strings.Replace(refYAML, "    checker:\n", "  checker:\n", 1)
		if _, err := LoadFileWithOverrides(writeConfig(t, badNest), nil); err == nil {
			t.Fatalf("Ref Verifier %s accepted unknown field verifier.checker", seat)
		}
	}

	if launchDir := strings.TrimSpace(os.Getenv("P1_LAUNCH_DIR")); launchDir != "" {
		exDir := filepath.Join(launchDir, "cortexd-1worker-3ref.example")
		wCfg, wErr := LoadFileWithOverrides(filepath.Join(exDir, "worker-01.yaml"), nil)
		if wErr != nil {
			t.Fatalf("real deploy worker-01.yaml failed LoadFileWithOverrides (KnownFields+Validate): %v", wErr)
		}
		if !wCfg.DiffusionOnly() || !wCfg.Diffusion.MM7Loopback {
			t.Fatalf("real deploy worker-01.yaml unexpected flags: diffusionOnly=%v mm7=%v", wCfg.DiffusionOnly(), wCfg.Diffusion.MM7Loopback)
		}
		for _, rn := range []string{"ref-verifier-01.yaml", "ref-verifier-02.yaml", "ref-verifier-03.yaml"} {
			rCfg, rErr := LoadFileWithOverrides(filepath.Join(exDir, rn), nil)
			if rErr != nil {
				t.Fatalf("real deploy %s failed LoadFileWithOverrides (KnownFields+Validate): %v", rn, rErr)
			}
			if !rCfg.AuditOnly() || !rCfg.V1Verify.Enabled || !rCfg.V1Verify.Reference {
				t.Fatalf("real deploy %s unexpected flags: auditOnly=%v v1=%+v", rn, rCfg.AuditOnly(), rCfg.V1Verify)
			}
		}
	}
}
