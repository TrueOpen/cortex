package chainclient

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// The chain's VerificationParamsV1 carries v1_protocol_enabled as field 44, which this node's
// generated params do not declare: it must be read from the unknown fields.
func TestV1ProtocolEnabledFromUnknownField44(t *testing.T) {
	for _, want := range []bool{false, true} {
		var wireBytes []byte
		wireBytes = protowire.AppendTag(wireBytes, 44, protowire.VarintType)
		v := uint64(0)
		if want {
			v = 1
		}
		wireBytes = protowire.AppendVarint(wireBytes, v)
		var verification taskv1.VerificationParamsV1
		if err := proto.Unmarshal(wireBytes, &verification); err != nil {
			t.Fatal(err)
		}
		if got := v1ProtocolEnabledIn(&verification); got != want {
			t.Fatalf("field 44 = %v, read %v", want, got)
		}
	}
	if v1ProtocolEnabledIn(nil) {
		t.Fatal("absent verification params read as V1 on")
	}
}
