package config

import (
	"strings"
	"testing"
)

// The deployment security baseline (monorepo 20-service-design/deployment-security-baseline),
// as checked in real mode: https on the node ports, and TLS required for a model
// service on another host. The integration / fake modes are unchanged.

func hardenedRealConfig() Config {
	cfg := validRealConfig()
	cfg.Node.RPCEndpoint = "https://node.example:26657"
	cfg.Node.RESTEndpoint = "https://node.example:1317"
	cfg.ModelManagement.Endpoint = "model.example:9090"
	cfg.ModelManagement.TLS = ModelServiceTLSConfig{PubkeyHash: strings.Repeat("ab", 32)}
	return cfg
}

func TestRealModeAcceptsAHardenedConfig(t *testing.T) {
	cfg := hardenedRealConfig()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("hardened real config rejected: %v", err)
	}
}

func TestRealModeAllowsLoopbackNodeAndModelServiceInPlaintext(t *testing.T) {
	cfg := hardenedRealConfig()
	cfg.Node.RPCEndpoint = "http://127.0.0.1:26657"
	cfg.Node.RESTEndpoint = "http://localhost:1317"
	cfg.ModelManagement.Endpoint = "127.0.0.1:9090"
	cfg.ModelManagement.TLS = ModelServiceTLSConfig{}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback plaintext endpoints rejected: %v", err)
	}
}

func TestRealModeRefusesWeakTransportSettings(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"plaintext remote rpc", func(c *Config) { c.Node.RPCEndpoint = "http://node.example:26657" }, "node.rpc_endpoint"},
		{"plaintext remote rest", func(c *Config) { c.Node.RESTEndpoint = "http://node.example:1317" }, "node.rest_endpoint"},
		{"remote model service without tls", func(c *Config) { c.ModelManagement.TLS = ModelServiceTLSConfig{} }, "model_management.tls"},
		{"model service tls with both ca and hash", func(c *Config) {
			c.ModelManagement.TLS = ModelServiceTLSConfig{CAFile: "/etc/cortex/model-ca.pem", PubkeyHash: strings.Repeat("ab", 32)}
		}, "model_management.tls"},
		{"model service malformed hash", func(c *Config) { c.ModelManagement.TLS = ModelServiceTLSConfig{PubkeyHash: "zz"} }, "pubkey_hash"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hardenedRealConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error naming %s", err, tc.want)
			}
		})
	}
}

// Baseline items 4 and 5: a model service on another host must use TLS, with no
// "a controlled internal network may be plaintext" exemption; the old allow_plaintext
// field is refused outright by strict YAML validation.
func TestRealModeHasNoPlaintextExemptionForRemoteModelService(t *testing.T) {
	cfg := hardenedRealConfig()
	cfg.ModelManagement.TLS = ModelServiceTLSConfig{}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "model_management.tls") {
		t.Fatalf("remote plaintext model service accepted: %v", err)
	}
	if strings.Contains(err.Error(), "allow_plaintext") {
		t.Fatalf("error still advertises the removed allow_plaintext switch: %v", err)
	}
}

func TestIntegrationModeKeepsPlaintextTransports(t *testing.T) {
	cfg := validRealConfig()
	cfg.Mode = ModeIntegration
	cfg.Nexus.AuthTokenFile = "/tmp/token"
	cfg.Nexus.AllowInsecureDescriptor = true
	cfg.Node.RPCEndpoint = "http://node.example:26657"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("integration mode must keep today's plaintext configs: %v", err)
	}
}

func TestTransportSecurityEnvironment(t *testing.T) {
	path := writeConfig(t, `
chain_id: trueopen-devnet-1
admin:
  uds_path: /tmp/cortexd.sock
node:
  rpc_endpoint: http://127.0.0.1:26657
artifacts:
  root: /tmp/cortex/evidence
store:
  path: /tmp/cortex/store.kv
signer:
  uri: file:///tmp/cortex/signer.key
`)
	t.Setenv("CORTEX_MODEL_SERVICE_TLS_PUBKEY_HASH", strings.Repeat("cd", 32))
	cfg, err := LoadFileWithOverrides(path, nil)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.ModelManagement.TLS.PubkeyHash != strings.Repeat("cd", 32) {
		t.Fatalf("environment not applied: model=%+v", cfg.ModelManagement.TLS)
	}
}

// node.tls names the chain node's self-signed certificate (ca_file) or public
// key fingerprint (pubkey_hash), with the same shape and rules as
// model_management.tls.
func TestNodeTLSAcceptsEitherTrustAnchor(t *testing.T) {
	for _, tls := range []NodeTLSConfig{
		{},
		{PubkeyHash: strings.Repeat("ab", 32)},
		{CAFile: "/etc/cortex/node-ca.pem"},
	} {
		cfg := hardenedRealConfig()
		cfg.Node.TLS = tls
		if err := cfg.Validate(); err != nil {
			t.Fatalf("node.tls %+v rejected: %v", tls, err)
		}
	}
}

func TestNodeTLSRefusesBadSettings(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"both ca and hash", func(c *Config) {
			c.Node.TLS = NodeTLSConfig{CAFile: "/etc/cortex/node-ca.pem", PubkeyHash: strings.Repeat("ab", 32)}
		}, "node.tls: set ca_file or pubkey_hash, not both"},
		{"short hash", func(c *Config) { c.Node.TLS = NodeTLSConfig{PubkeyHash: "abcd"} }, "node.tls.pubkey_hash must be 64 lowercase hex"},
		{"long hash", func(c *Config) { c.Node.TLS = NodeTLSConfig{PubkeyHash: strings.Repeat("ab", 33)} }, "node.tls.pubkey_hash must be 64 lowercase hex"},
		{"uppercase hash", func(c *Config) { c.Node.TLS = NodeTLSConfig{PubkeyHash: strings.Repeat("AB", 32)} }, "node.tls.pubkey_hash must be 64 lowercase hex"},
		{"http rpc endpoint", func(c *Config) {
			c.Node.RPCEndpoint = "http://127.0.0.1:26657"
			c.Node.TLS = NodeTLSConfig{PubkeyHash: strings.Repeat("ab", 32)}
		}, `node.tls is set but node.rpc_endpoint "http://127.0.0.1:26657" is not https://`},
		{"http rest endpoint", func(c *Config) {
			c.Node.RESTEndpoint = "http://127.0.0.1:1317"
			c.Node.TLS = NodeTLSConfig{CAFile: "/etc/cortex/node-ca.pem"}
		}, `node.tls is set but node.rest_endpoint "http://127.0.0.1:1317" is not https://`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hardenedRealConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

// The https rule for a configured node.tls holds outside real mode too: a
// trust anchor that an http:// endpoint would silently ignore is a mistake in
// every mode.
func TestNodeTLSWithPlaintextEndpointIsRefusedInIntegrationMode(t *testing.T) {
	cfg := validRealConfig()
	cfg.Mode = ModeIntegration
	cfg.Nexus.AuthTokenFile = "/tmp/token"
	cfg.Nexus.AllowInsecureDescriptor = true
	cfg.Node.RPCEndpoint = "http://node.example:26657"
	cfg.Node.TLS = NodeTLSConfig{PubkeyHash: strings.Repeat("ab", 32)}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "node.tls is set but node.rpc_endpoint") {
		t.Fatalf("Validate = %v, want the node.tls https refusal", err)
	}
}

// Without node.tls the existing rule is unchanged: a remote node endpoint must be
// https:// in real mode, and loopback may be plaintext.
func TestRealModeStillRequiresHTTPSForRemoteNodeWithoutNodeTLS(t *testing.T) {
	cfg := hardenedRealConfig()
	cfg.Node.RPCEndpoint = "http://node.example:26657"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must use https:// in real mode") {
		t.Fatalf("Validate = %v, want the real-mode https rule", err)
	}
}

func TestNodeTLSYAMLAndEnvironment(t *testing.T) {
	path := writeConfig(t, `
chain_id: trueopen-devnet-1
admin:
  uds_path: /tmp/cortexd.sock
node:
  rpc_endpoint: https://62.84.178.46:26657
  tls:
    pubkey_hash: "`+strings.Repeat("ab", 32)+`"
artifacts:
  root: /tmp/cortex/evidence
store:
  path: /tmp/cortex/store.kv
signer:
  uri: file:///tmp/cortex/signer.key
`)
	cfg, err := LoadFileWithOverrides(path, nil)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.Node.TLS.PubkeyHash != strings.Repeat("ab", 32) || cfg.Node.TLS.CAFile != "" {
		t.Fatalf("node.tls from YAML = %+v", cfg.Node.TLS)
	}

	t.Setenv("CORTEX_NODE_TLS_PUBKEY_HASH", strings.Repeat("cd", 32))
	cfg, err = LoadFileWithOverrides(path, nil)
	if err != nil {
		t.Fatalf("LoadFile with CORTEX_NODE_TLS_PUBKEY_HASH: %v", err)
	}
	if cfg.Node.TLS.PubkeyHash != strings.Repeat("cd", 32) {
		t.Fatalf("CORTEX_NODE_TLS_PUBKEY_HASH not applied: %+v", cfg.Node.TLS)
	}

	// Setting the other field through the environment on top of a YAML pin is the
	// "both set" mistake, reported as such.
	t.Setenv("CORTEX_NODE_TLS_CA_FILE", "/etc/cortex/node-ca.pem")
	if _, err := LoadFileWithOverrides(path, nil); err == nil || !strings.Contains(err.Error(), "node.tls: set ca_file or pubkey_hash, not both") {
		t.Fatalf("LoadFile with both node.tls fields = %v, want the both-set refusal", err)
	}

	// Flags (cortexd --node-tls-*) win over the environment.
	cfg, err = LoadFileWithOverrides(path, map[string]string{"node_tls_pubkey_hash": ""})
	if err != nil {
		t.Fatalf("LoadFileWithOverrides: %v", err)
	}
	if cfg.Node.TLS.CAFile != "/etc/cortex/node-ca.pem" || cfg.Node.TLS.PubkeyHash != "" {
		t.Fatalf("node.tls after flag override = %+v", cfg.Node.TLS)
	}
}

// node.grpc_endpoint is optional; when set it must name its scheme, carry the
// node.tls trust when that is set, and be TLS in real mode unless it is on
// loopback.
func TestNodeGRPCEndpoint(t *testing.T) {
	for _, endpoint := range []string{"", "grpcs://node.example:9443", "https://node.example:9443", "grpc://127.0.0.1:9090"} {
		cfg := hardenedRealConfig()
		cfg.Node.GRPCEndpoint = endpoint
		if err := cfg.Validate(); err != nil {
			t.Fatalf("node.grpc_endpoint %q rejected: %v", endpoint, err)
		}
	}
	cfg := hardenedRealConfig()
	cfg.Node.GRPCEndpoint = "grpcs://node.example:9443"
	cfg.Node.TLS = NodeTLSConfig{PubkeyHash: strings.Repeat("ab", 32)}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("grpcs endpoint with node.tls rejected: %v", err)
	}

	cases := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"no scheme", func(c *Config) { c.Node.GRPCEndpoint = "node.example:9443" }, "node.grpc_endpoint: gRPC endpoint"},
		{"no port", func(c *Config) { c.Node.GRPCEndpoint = "grpcs://node.example" }, "must be scheme://host:port"},
		{"remote plaintext in real mode", func(c *Config) { c.Node.GRPCEndpoint = "grpc://node.example:9090" }, "node.grpc_endpoint \"grpc://node.example:9090\" must use grpcs:// in real mode"},
		{"plaintext with node.tls", func(c *Config) {
			c.Node.RPCEndpoint = "https://127.0.0.1:26657"
			c.Node.GRPCEndpoint = "grpc://127.0.0.1:9090"
			c.Node.TLS = NodeTLSConfig{PubkeyHash: strings.Repeat("ab", 32)}
		}, "node.tls is set but node.grpc_endpoint"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := hardenedRealConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Validate = %v, want an error containing %q", err, tc.want)
			}
		})
	}
}

func TestNodeGRPCEndpointYAMLEnvironmentAndFlag(t *testing.T) {
	path := writeConfig(t, `
chain_id: trueopen-devnet-1
admin:
  uds_path: /tmp/cortexd.sock
node:
  rpc_endpoint: https://62.84.178.46:26667
  grpc_endpoint: grpcs://62.84.178.46:9443
artifacts:
  root: /tmp/cortex/evidence
store:
  path: /tmp/cortex/store.kv
signer:
  uri: file:///tmp/cortex/signer.key
`)
	cfg, err := LoadFileWithOverrides(path, nil)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	if cfg.Node.GRPCEndpoint != "grpcs://62.84.178.46:9443" {
		t.Fatalf("node.grpc_endpoint from YAML = %q", cfg.Node.GRPCEndpoint)
	}
	t.Setenv("CORTEX_NODE_GRPC", "grpcs://157.173.118.182:9443")
	if cfg, err = LoadFileWithOverrides(path, nil); err != nil || cfg.Node.GRPCEndpoint != "grpcs://157.173.118.182:9443" {
		t.Fatalf("CORTEX_NODE_GRPC: %q, %v", cfg.Node.GRPCEndpoint, err)
	}
	// An empty flag value turns the gRPC path off again.
	if cfg, err = LoadFileWithOverrides(path, map[string]string{"node_grpc": ""}); err != nil || cfg.Node.GRPCEndpoint != "" {
		t.Fatalf("--node-grpc override: %q, %v", cfg.Node.GRPCEndpoint, err)
	}
}
