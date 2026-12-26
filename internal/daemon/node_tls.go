package daemon

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/nodeswitch"
	"github.com/TrueOpen/cortex/internal/tlstrust"
)

// nodeHTTPTransport is the one transport every client that talks to the chain
// node uses: the Keeper ABCI query client, the CometBFT event and status
// client, and the Cosmos REST client behind transaction broadcast. With
// node.tls set it trusts exactly the configured certificate (ca_file) or public
// key (pubkey_hash); with node.tls empty it is nil, so each client keeps
// http.DefaultTransport and the system root CAs.
//
// With node.backups set it is a *nodeswitch.Switch, which sends the requests of
// all of them to the node in use.
func nodeHTTPTransport(cfg config.Config) (http.RoundTripper, error) {
	first, err := tlstrust.HTTPTransport("node tls", cfg.Node.TLS.CAFile, cfg.Node.TLS.PubkeyHash)
	if err != nil || len(cfg.Node.Backups) == 0 {
		return first, err
	}
	nodes := []nodeswitch.Node{{RPC: cfg.Node.RPCEndpoint, REST: cfg.Node.RESTEndpoint, Transport: first}}
	for i, b := range cfg.Node.Backups {
		t, err := tlstrust.HTTPTransport(fmt.Sprintf("node backup %d tls", i), b.TLS.CAFile, b.TLS.PubkeyHash)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, nodeswitch.Node{RPC: b.RPCEndpoint, REST: b.RESTEndpoint, Transport: t})
	}
	s, err := nodeswitch.New(nodeswitch.Config{
		ChainID: cfg.ChainID, Nodes: nodes, MaxLag: cfg.Node.EffectiveSwitchLagBlocks(),
		ReturnAfter: time.Duration(cfg.Node.ReturnAfterMS) * time.Millisecond,
	})
	if err != nil {
		return nil, err
	}
	s.Start(context.Background())
	return s, nil
}

// newNodeKeeperClient is the Keeper client for node.rpc_endpoint over
// transport, with its state reads sent to node.grpc_endpoint when that is set.
// The gRPC connection trusts the same node.tls as transport. With node.backups
// set these reads go to the node in use, like everything else.
func newNodeKeeperClient(cfg config.Config, transport http.RoundTripper) (*chainclient.KeeperABCIClient, error) {
	client := chainclient.NewKeeperABCIClientWithTransport(cfg.Node.RPCEndpoint, transport)
	if cfg.Node.GRPCEndpoint == "" {
		return client, nil
	}
	tlsConfig, err := tlstrust.ClientConfig("node tls", cfg.Node.TLS.CAFile, cfg.Node.TLS.PubkeyHash)
	if err != nil {
		return nil, err
	}
	nodes, ok := transport.(*nodeswitch.Switch)
	if !ok {
		return client.EnableGRPC(cfg.Node.GRPCEndpoint, tlsConfig)
	}
	// The same order as nodeHTTPTransport's.
	endpoints := []chainclient.GRPCNode{{Endpoint: cfg.Node.GRPCEndpoint, TLS: tlsConfig}}
	for i, b := range cfg.Node.Backups {
		tlsConfig, err := tlstrust.ClientConfig(fmt.Sprintf("node backup %d tls", i), b.TLS.CAFile, b.TLS.PubkeyHash)
		if err != nil {
			return nil, err
		}
		endpoints = append(endpoints, chainclient.GRPCNode{Endpoint: b.GRPCEndpoint, TLS: tlsConfig})
	}
	return client.EnableGRPCNodes(endpoints, nodes.Hold)
}
