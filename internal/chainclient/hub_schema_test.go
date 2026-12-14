package chainclient

import (
	"context"
	"testing"

	"github.com/cosmos/gogoproto/proto"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
)

// A V1 chain runs Hub params schema 3 (package A real-chain run: Cortex
// required exactly 2 in three reads and did not start). Every read takes 2 and
// above; nothing below 2.
func TestHubParamsReadsTakeSchema3(t *testing.T) {
	for v, want := range map[uint32]bool{0: false, 1: false, 2: true, 3: true, 4: true} {
		if HubParamsSchemaSupported(v) != want {
			t.Fatalf("schema %d", v)
		}
	}
	for _, schema := range []uint32{2, 3} {
		params := &hubv1.HubParamsV2{SchemaVersion: schema,
			Epoch:   &hubv1.EpochParamsV1{EpochLengthBlocks: 10},
			Support: &hubv1.SupportParamsV1{SupportWindowEpochs: 3},
			Service: &hubv1.ServiceParamsV1{ServiceUnbondingPeriodBlocks: 100, MinTaskLiability: &sharedv1.Amount{AtomicUnits: "10"}},
			Model:   &hubv1.ModelParamsV1{MaxManifestUriBytes: 512},
			Builder: &hubv1.BuilderParamsV1{SettlementBuilderGraceBlocks: 5}}
		server := newABCITestServer(t, func(path, _ string, _ []byte) (proto.Message, uint32, string) {
			return &hubv1.QueryHubParamsResponse{Params: params}, 0, ""
		})
		c := NewKeeperABCIClient(server.URL)
		if p, err := c.Params(context.Background()); err != nil || p.DailySupportWindowBlocks != 30 {
			t.Fatalf("schema %d Params: %+v %v", schema, p, err)
		}
		if l, err := c.WorkerLiabilityParamsAt(context.Background(), 900); err != nil || l.MinTaskLiability != 10 {
			t.Fatalf("schema %d liability: %+v %v", schema, l, err)
		}
		if v, err := c.HubParamsSchemaVersion(context.Background()); err != nil || v != schema {
			t.Fatalf("schema %d read as %d %v", schema, v, err)
		}
		server.Close()
	}
	server := newABCITestServer(t, func(string, string, []byte) (proto.Message, uint32, string) {
		return &hubv1.QueryHubParamsResponse{Params: &hubv1.HubParamsV2{SchemaVersion: 1, Service: &hubv1.ServiceParamsV1{MinTaskLiability: &sharedv1.Amount{AtomicUnits: "10"}}}}, 0, ""
	})
	t.Cleanup(server.Close)
	if _, err := NewKeeperABCIClient(server.URL).WorkerLiabilityParamsAt(context.Background(), 900); err == nil {
		t.Fatal("schema 1 accepted")
	}
}
