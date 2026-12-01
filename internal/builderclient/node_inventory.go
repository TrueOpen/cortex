package builderclient

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/codec"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
)

// NodeInventoryClient is the IngressAPI call of the display-only node
// inventory report (wire docs/NODE_INVENTORY_REPORT.md). It belongs to no Task.
type NodeInventoryClient interface {
	ReportNodeInventory(ctx context.Context, endpoint string, report *nexusv1.NodeInventoryReportV1, digest codec.Hash) (NodeInventoryAck, error)
}

// NodeInventoryAck is a Builder's acknowledgement that it stores the report.
type NodeInventoryAck struct {
	Idempotent     bool
	StoredSequence uint64
}

// ErrNodeInventoryUnsupported is the answer of a Builder that does not serve
// node inventories (an older build, or the feature switched off).
var ErrNodeInventoryUnsupported = errors.New("the Builder does not serve node inventory reports")

// NodeInventoryRefusal is a Builder's refusal of a report, with the
// NEXUS_INVENTORY_* reason it named. StoredSequence is set on STALE: the
// report_sequence the Builder holds, which the next report must exceed.
type NodeInventoryRefusal struct {
	Code           connect.Code
	Reason         string
	StoredSequence uint64
	err            error
}

func (e *NodeInventoryRefusal) Error() string { return e.err.Error() }
func (e *NodeInventoryRefusal) Unwrap() error { return e.err }

// Reasons a Builder names (Nexus internal/nodeinventory).
const (
	InventoryMalformed       = "NEXUS_INVENTORY_MALFORMED"
	InventoryWrongChain      = "NEXUS_INVENTORY_WRONG_CHAIN"
	InventoryConflict        = "NEXUS_INVENTORY_CONFLICT"
	InventoryUnknownOperator = "NEXUS_INVENTORY_UNKNOWN_OPERATOR"
	InventoryNonceMismatch   = "NEXUS_INVENTORY_NONCE_MISMATCH"
	InventoryHeightAhead     = "NEXUS_INVENTORY_HEIGHT_AHEAD"
	InventoryExpired         = "NEXUS_INVENTORY_EXPIRED"
	InventoryStale           = "NEXUS_INVENTORY_STALE"
	InventoryBadSignature    = "NEXUS_INVENTORY_BAD_SIGNATURE"
	InventoryRateLimited     = "NEXUS_INVENTORY_RATE_LIMITED"
	InventoryUnavailable     = "NEXUS_INVENTORY_UNAVAILABLE"
)

var inventoryReason = regexp.MustCompile(`NEXUS_INVENTORY_[A-Z_]+`)

func (c *ConnectTaskDataClient) ReportNodeInventory(ctx context.Context, endpoint string, report *nexusv1.NodeInventoryReportV1, digest codec.Hash) (NodeInventoryAck, error) {
	if report == nil || len(report.GetServiceSignature()) == 0 {
		return NodeInventoryAck{}, Permanent(fmt.Errorf("node inventory report requires a signed report"))
	}
	if digest == (codec.Hash{}) {
		return NodeInventoryAck{}, Permanent(fmt.Errorf("node inventory report requires its signing digest"))
	}
	client, err := c.ingress(endpoint)
	if err != nil {
		return NodeInventoryAck{}, err
	}
	req := connect.NewRequest(&nexusv1.ReportNodeInventoryRequest{Report: proto.Clone(report).(*nexusv1.NodeInventoryReportV1)})
	c.authorize(req.Header())
	response, err := client.ReportNodeInventory(ctx, req)
	if err != nil {
		return NodeInventoryAck{}, nodeInventoryError(err)
	}
	// The echoed digest binds the acknowledgement to the material this node
	// signed; anything else acknowledges nothing.
	if response == nil || response.Msg == nil || !response.Msg.GetAccepted() ||
		response.Msg.GetReportDigest() != ToIngressHash32(hex.EncodeToString(digest[:])) {
		return NodeInventoryAck{}, fmt.Errorf("node inventory acknowledgment does not name this report's digest")
	}
	return NodeInventoryAck{Idempotent: response.Msg.GetIdempotent(), StoredSequence: response.Msg.GetStoredSequence()}, nil
}

func nodeInventoryError(err error) error {
	procedure := nexusv1connect.IngressAPIReportNodeInventoryProcedure
	code := connect.CodeOf(err)
	if code == connect.CodeUnimplemented {
		return fmt.Errorf("%s: %w", procedure, ErrNodeInventoryUnsupported)
	}
	reason := inventoryReason.FindString(err.Error())
	if reason == "" {
		return classifyConnectError(procedure, err)
	}
	refusal := &NodeInventoryRefusal{Code: code, Reason: reason, err: fmt.Errorf("%s: %w", procedure, err)}
	var connectErr *connect.Error
	if reason == InventoryStale && errors.As(err, &connectErr) {
		for _, detail := range connectErr.Details() {
			if value, valueErr := detail.Value(); valueErr == nil {
				if held, ok := value.(*nexusv1.ReportNodeInventoryResponse); ok {
					refusal.StoredSequence = held.GetStoredSequence()
				}
			}
		}
	}
	return refusal
}
