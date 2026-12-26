package config

import (
	"strings"
	"testing"
)

func TestNodeBackupProblems(t *testing.T) {
	good := NodeBackupConfig{RPCEndpoint: "https://b:1", RESTEndpoint: "https://b:2", TLS: NodeTLSConfig{PubkeyHash: strings.Repeat("a", 64)}}
	with := func(f func(*NodeBackupConfig)) NodeBackupConfig { b := good; f(&b); return b }
	for name, tc := range map[string]struct {
		b    NodeBackupConfig
		want string
	}{
		"good":        {good, ""},
		"no rest":     {with(func(b *NodeBackupConfig) { b.RESTEndpoint = "" }), "node.backups[0].rest_endpoint is required"},
		"repeated":    {with(func(b *NodeBackupConfig) { b.RPCEndpoint = "https://a:1/" }), "repeats node.rpc_endpoint"},
		"bad pin":     {with(func(b *NodeBackupConfig) { b.TLS.PubkeyHash = "x" }), "node.backups[0].tls"},
		"grpc alone":  {with(func(b *NodeBackupConfig) { b.GRPCEndpoint = "grpcs://b:3" }), "node.grpc_endpoint is not"},
		"grpc plain":  {with(func(b *NodeBackupConfig) { b.GRPCEndpoint = "grpc://b:3" }), "is plaintext"},
		"tls on http": {with(func(b *NodeBackupConfig) { b.RPCEndpoint = "http://b:1" }), "is not https://"},
	} {
		c := Config{}
		c.Node = NodeConfig{RPCEndpoint: "https://a:1", RESTEndpoint: "https://a:2", Backups: []NodeBackupConfig{tc.b}}
		got := strings.Join(c.nodeTLSProblems(), "; ")
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: problems %q, want %q", name, got, tc.want)
		}
	}
	c := Config{}
	c.Node = NodeConfig{Backups: []NodeBackupConfig{{RPCEndpoint: "http://10.0.0.1:1", RESTEndpoint: "https://10.0.0.1:2"}}}
	if got := strings.Join(c.realModeTransportProblems(""), "; "); !strings.Contains(got, "node.backups[0].rpc_endpoint") {
		t.Errorf("plaintext backup in real mode: %q", got)
	}
	if got := c.Node.EffectiveSwitchLagBlocks(); got != 8 {
		t.Errorf("default switch lag %d", got)
	}
}
