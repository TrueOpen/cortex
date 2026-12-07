package chainclient

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

func TestWorkerBondOrderValueMultipleFromUnknownField(t *testing.T) {
	base, err := proto.Marshal(&hubv1.ServiceParamsV1{ObjectiveForgerySlashBps: 300})
	if err != nil {
		t.Fatal(err)
	}
	if got := WorkerBondOrderValueMultiple(&hubv1.ServiceParamsV1{}); got != 0 {
		t.Fatalf("absent = %d", got)
	}
	raw := protowire.AppendVarint(protowire.AppendTag(base, workerBondOrderValueMultipleField, protowire.VarintType), 400)
	var s hubv1.ServiceParamsV1
	if err := proto.Unmarshal(raw, &s); err != nil {
		t.Fatal(err)
	}
	if got := WorkerBondOrderValueMultiple(&s); got != 400 || s.GetObjectiveForgerySlashBps() != 300 {
		t.Fatalf("multiple = %d", got)
	}
}
