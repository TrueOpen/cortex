package chainclient

import (
	"context"
	"encoding/hex"
	"net/http"
	"testing"

	gogoproto "github.com/cosmos/gogoproto/proto"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// The chain's VerificationParamsV1 carries v1_protocol_enabled as field 44. It is read through
// the descriptor when the generated params declare it and from the unknown fields otherwise; the
// wire bytes below decode into whichever the bindings have.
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

// The chain's rule for one task: frozen schema_version >= 3 and v1_protocol_enabled.
func TestTaskV1EnabledFollowsFrozenSchemaAndFlag(t *testing.T) {
	flag := func(on bool) *taskv1.VerificationParamsV1 {
		var b []byte
		b = protowire.AppendTag(b, 44, protowire.VarintType)
		v := uint64(0)
		if on {
			v = 1
		}
		b = protowire.AppendVarint(b, v)
		var p taskv1.VerificationParamsV1
		if err := proto.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	for _, c := range []struct {
		schema uint32
		on     bool
		want   bool
	}{{2, true, false}, {3, false, false}, {3, true, true}, {4, true, true}} {
		if got := taskV1Enabled(&taskv1.TaskParamsV1{SchemaVersion: c.schema, Verification: flag(c.on)}); got != c.want {
			t.Fatalf("schema %d flag %v: %v, want %v", c.schema, c.on, got, c.want)
		}
	}
	if taskV1Enabled(nil) {
		t.Fatal("no frozen params read as V1")
	}
}

// D5 round 3, second revision: the speech receipt unit follows the task's frozen parameters, as
// the chain judges it, never the current switch. Task "before" was accepted before V1 was switched
// on and its receipt is signed after: it stays pre-V1 (work units). Task "after" was accepted after
// the switch: V1 (milliseconds). Task "offlater" was accepted under V1 and the switch was later
// turned off: still V1.
func TestTaskV1ProtocolEnabledReadsFrozenParamsNotTheCurrentSwitch(t *testing.T) {
	verification := func(on bool) *taskv1.VerificationParamsV1 {
		b := protowire.AppendTag(nil, 44, protowire.VarintType)
		v := uint64(0)
		if on {
			v = 1
		}
		b = protowire.AppendVarint(b, v)
		var p taskv1.VerificationParamsV1
		if err := proto.Unmarshal(b, &p); err != nil {
			t.Fatal(err)
		}
		return &p
	}
	ids := map[string]byte{"before": 0x01, "after": 0x02, "offlater": 0x03}
	frozen := map[byte]bool{0x01: false, 0x02: true, 0x03: true}
	for _, current := range []bool{true, false} {
		server := newABCITestServer(t, func(path, _ string, data []byte) (gogoproto.Message, uint32, string) {
			switch path {
			case taskQuery + "Params":
				return &taskv1.QueryTaskParamsResponse{Params: &taskv1.TaskParamsV1{SchemaVersion: 3, Verification: verification(current)}}, 0, ""
			case taskQuery + "TaskFrozenParams":
				var req taskv1.QueryTaskFrozenParamsRequest
				if err := proto.Unmarshal(data, &req); err != nil || len(req.TaskId) != 32 {
					return &taskv1.QueryTaskFrozenParamsResponse{}, 1, "bad task id"
				}
				return &taskv1.QueryTaskFrozenParamsResponse{Params: &taskv1.TaskParamsV1{SchemaVersion: 3, Verification: verification(frozen[req.TaskId[0]])}}, 0, ""
			}
			t.Errorf("unexpected query %q", path)
			return &taskv1.QueryTaskParamsResponse{}, 1, "unexpected"
		})
		client := NewKeeperABCIClientWithTransport(server.URL, http.DefaultTransport)
		for name, b := range ids {
			id := make([]byte, 32)
			id[0] = b
			got, err := client.TaskV1ProtocolEnabled(context.Background(), "0x"+hex.EncodeToString(id))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if got != frozen[b] {
				t.Fatalf("current switch %v, task %s: V1 = %v, want the frozen %v", current, name, got, frozen[b])
			}
		}
		server.Close()
	}
}

// With bindings that declare the field (the unified V1 wire), the typed field is what is read.
func TestV1ProtocolEnabledFromTheDeclaredField(t *testing.T) {
	if !v1ProtocolEnabledIn(&taskv1.VerificationParamsV1{V1ProtocolEnabled: true}) {
		t.Fatal("declared v1_protocol_enabled = true read as false")
	}
	if v1ProtocolEnabledIn(&taskv1.VerificationParamsV1{}) {
		t.Fatal("declared v1_protocol_enabled = false read as true")
	}
	if !taskV1Enabled(&taskv1.TaskParamsV1{SchemaVersion: 3, Verification: &taskv1.VerificationParamsV1{V1ProtocolEnabled: true}}) {
		t.Fatal("schema 3 with the declared flag on is not V1")
	}
}
