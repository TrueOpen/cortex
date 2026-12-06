package main

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/builderclient"
	"github.com/TrueOpen/cortex/internal/buildinfo"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/inventory"
)

// newNodeInventoryReporter wires the display-only GPU inventory report, or
// says why it stays off. It runs with the workload, because it signs with the
// confirmed service key.
//
// The local GPUs are reported only when they are the engine's: a fake model
// transport has none worth reporting, an audit-only node has no engine, and a
// model service on another host (the ivc worker service, for a diffusion-only
// node) serves from GPUs this node cannot see.
func newNodeInventoryReporter(cfg config.Config, rt *daemon.Runtime) (*daemon.NodeInventoryReporter, string) {
	inv := cfg.Inventory
	switch {
	case !inv.Enabled:
		return nil, ""
	case inv.Source == config.InventorySourceNone:
		return nil, "inventory.source is none"
	case !cfg.UsesRealDependencies() || rt == nil:
		return nil, "the node does not run against a chain"
	case cfg.AuditOnly():
		return nil, "an audit-only node has no inference engine"
	case cfg.DiffusionOnly() && !loopbackEndpoint(cfg.Diffusion.ServiceURL):
		return nil, fmt.Sprintf("the ivc worker service %q is not on this host, so its GPUs are not the ones this node can read", cfg.Diffusion.ServiceURL)
	case !cfg.DiffusionOnly() && cfg.ModelManagement.Transport == "fake":
		return nil, "the model transport is fake"
	case !cfg.DiffusionOnly() && !loopbackEndpoint(cfg.ModelManagement.Endpoint):
		return nil, fmt.Sprintf("the model service %q is not on this host, so its GPUs are not the ones this node can read", cfg.ModelManagement.Endpoint)
	case rt.BuilderEndpoints == nil || len(cfg.Dispatch.Builders) == 0:
		return nil, "no Builder is configured"
	}
	client, ok := rt.Dependencies.TaskData.(builderclient.NodeInventoryClient)
	if !ok {
		return nil, "the Nexus client cannot report node inventories"
	}
	keeper, ok := rt.Dependencies.Keeper.(daemon.KeeperIdentityReader)
	if !ok {
		return nil, "the Keeper client cannot read the service key"
	}
	operator := cfg.LocalIdentity.OperatorAddress
	sign := rt.DispatchSigner()
	reporter, err := daemon.NewNodeInventoryReporter(daemon.NodeInventoryConfig{
		ChainID: cfg.ChainID, Operator: operator, Region: inv.Region, CortexVersion: buildinfo.Version,
		Collector: inventory.NvidiaSMI{Path: inv.NvidiaSMIPath},
		Client:    client, Endpoints: rt.BuilderEndpoints, Builders: cfg.Dispatch.Builders,
		Height: rt.Dependencies.Keeper.ChainHeight,
		ServiceNonce: func(ctx context.Context) (uint64, error) {
			key, err := keeper.CurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, operator, 0)
			if err != nil {
				return 0, err
			}
			return key.AuthorizationNonce.Uint64(), nil
		},
		Sign:           func(ctx context.Context, digest [32]byte) ([]byte, error) { return sign(ctx, digest) },
		ValidityBlocks: inv.ValidityBlocks,
		RefreshEvery:   time.Duration(inv.RefreshIntervalMS) * time.Millisecond,
	})
	if err != nil {
		return nil, err.Error()
	}
	return reporter, ""
}

// loopbackEndpoint reports a model service endpoint on this host. Both URLs
// (http://127.0.0.1:8000) and bare host:port (gRPC) are accepted.
func loopbackEndpoint(endpoint string) bool {
	endpoint = strings.TrimSpace(endpoint)
	host := endpoint
	if parsed, err := url.Parse(endpoint); err == nil && parsed.Host != "" {
		host = parsed.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func logNodeInventoryOff(cfg config.Config, why string) {
	if cfg.Inventory.Enabled && why != "" {
		slog.Warn("inventory.enabled is set but no GPU inventory is reported", "why", why)
	}
}
