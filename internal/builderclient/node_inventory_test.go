package builderclient

import (
	"context"
	"encoding/hex"
	"errors"
	"testing"

	"connectrpc.com/connect"

	"github.com/TrueOpen/cortex/internal/codec"
	nexusv1 "github.com/TrueOpen/cortex/proto/nexus/v1"
	"github.com/TrueOpen/cortex/proto/nexus/v1/nexusv1connect"
)

type inventoryHandler struct {
	nexusv1connect.UnimplementedIngressAPIHandler
	report func(*connect.Request[nexusv1.ReportNodeInventoryRequest]) (*connect.Response[nexusv1.ReportNodeInventoryResponse], error)
}

func (h *inventoryHandler) ReportNodeInventory(_ context.Context, r *connect.Request[nexusv1.ReportNodeInventoryRequest]) (*connect.Response[nexusv1.ReportNodeInventoryResponse], error) {
	return h.report(r)
}

func signedInventory() (*nexusv1.NodeInventoryReportV1, codec.Hash) {
	digest := codec.Hash{1, 2, 3}
	return &nexusv1.NodeInventoryReportV1{ChainId: "c", ReportSequence: 7, ServiceSignature: make([]byte, 64)}, digest
}

func TestReportNodeInventoryCarriesTheAPIKeyAndChecksTheDigest(t *testing.T) {
	report, digest := signedInventory()
	var auth string
	server := newTaskDataTestServer(t, &inventoryHandler{report: func(r *connect.Request[nexusv1.ReportNodeInventoryRequest]) (*connect.Response[nexusv1.ReportNodeInventoryResponse], error) {
		auth = r.Header().Get("Authorization")
		if r.Msg.GetReport().GetReportSequence() != 7 {
			return nil, connect.NewError(connect.CodeInvalidArgument, errors.New("NEXUS_INVENTORY_MALFORMED: other report"))
		}
		return connect.NewResponse(&nexusv1.ReportNodeInventoryResponse{
			Accepted: true, Idempotent: true, StoredSequence: 7, ReportDigest: ToIngressHash32(hex.EncodeToString(digest[:])),
		}), nil
	}})
	ack, err := newTestTaskDataClient(server.Client(), "secret").ReportNodeInventory(context.Background(), server.URL, report, digest)
	if err != nil {
		t.Fatal(err)
	}
	if !ack.Idempotent || ack.StoredSequence != 7 || auth != "Bearer secret" {
		t.Fatalf("ack %+v, Authorization %q", ack, auth)
	}
}

func TestReportNodeInventoryRefusesAnotherDigest(t *testing.T) {
	report, digest := signedInventory()
	server := newTaskDataTestServer(t, &inventoryHandler{report: func(*connect.Request[nexusv1.ReportNodeInventoryRequest]) (*connect.Response[nexusv1.ReportNodeInventoryResponse], error) {
		return connect.NewResponse(&nexusv1.ReportNodeInventoryResponse{Accepted: true, ReportDigest: ToIngressHash32(hex.EncodeToString(make([]byte, 32)))}), nil
	}})
	if _, err := newTestTaskDataClient(server.Client(), "").ReportNodeInventory(context.Background(), server.URL, report, digest); err == nil {
		t.Fatal("an acknowledgement of another report was accepted")
	}
}

// STALE carries the Builder's stored sequence as a ReportNodeInventoryResponse
// error detail, as Nexus sends it.
func TestReportNodeInventoryReadsTheStoredSequenceOfAStaleRefusal(t *testing.T) {
	report, digest := signedInventory()
	server := newTaskDataTestServer(t, &inventoryHandler{report: func(*connect.Request[nexusv1.ReportNodeInventoryRequest]) (*connect.Response[nexusv1.ReportNodeInventoryResponse], error) {
		ce := connect.NewError(connect.CodeFailedPrecondition, errors.New("NEXUS_INVENTORY_STALE: a newer report is stored (nonce 1, report_sequence 99)"))
		detail, err := connect.NewErrorDetail(&nexusv1.ReportNodeInventoryResponse{StoredSequence: 99})
		if err != nil {
			return nil, err
		}
		ce.AddDetail(detail)
		return nil, ce
	}})
	_, err := newTestTaskDataClient(server.Client(), "").ReportNodeInventory(context.Background(), server.URL, report, digest)
	var refusal *NodeInventoryRefusal
	if !errors.As(err, &refusal) || refusal.Reason != InventoryStale || refusal.StoredSequence != 99 || refusal.Code != connect.CodeFailedPrecondition {
		t.Fatalf("error %v (%+v)", err, refusal)
	}
}

func TestReportNodeInventoryNamesTheRefusal(t *testing.T) {
	for reason, code := range map[string]connect.Code{
		InventoryBadSignature: connect.CodePermissionDenied, InventoryRateLimited: connect.CodeResourceExhausted,
		InventoryNonceMismatch: connect.CodeFailedPrecondition, InventoryWrongChain: connect.CodeInvalidArgument,
	} {
		t.Run(reason, func(t *testing.T) {
			report, digest := signedInventory()
			server := newTaskDataTestServer(t, &inventoryHandler{report: func(*connect.Request[nexusv1.ReportNodeInventoryRequest]) (*connect.Response[nexusv1.ReportNodeInventoryResponse], error) {
				return nil, connect.NewError(code, errors.New(reason+": refused"))
			}})
			_, err := newTestTaskDataClient(server.Client(), "").ReportNodeInventory(context.Background(), server.URL, report, digest)
			var refusal *NodeInventoryRefusal
			if !errors.As(err, &refusal) || refusal.Reason != reason || refusal.Code != code {
				t.Fatalf("error %v", err)
			}
		})
	}
}

// A Builder without the feature answers Unimplemented (the handler default).
func TestReportNodeInventoryUnsupportedBuilder(t *testing.T) {
	report, digest := signedInventory()
	server := newTaskDataTestServer(t, &nexusv1connect.UnimplementedIngressAPIHandler{})
	_, err := newTestTaskDataClient(server.Client(), "").ReportNodeInventory(context.Background(), server.URL, report, digest)
	if !errors.Is(err, ErrNodeInventoryUnsupported) {
		t.Fatalf("error %v", err)
	}
}

func TestReportNodeInventoryNeedsASignedReport(t *testing.T) {
	_, digest := signedInventory()
	if _, err := newTestTaskDataClient(nil, "").ReportNodeInventory(context.Background(), "http://unused", &nexusv1.NodeInventoryReportV1{}, digest); !IsPermanent(err) {
		t.Fatalf("error %v", err)
	}
}
