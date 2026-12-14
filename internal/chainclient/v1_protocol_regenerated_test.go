package chainclient

import (
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// regeneratedVerificationParams is VerificationParamsV1 as bindings regenerated from the V1 wire
// protos describe it: this node's descriptor with field 44 declared as
// "bool v1_protocol_enabled". It is built from a copy of the file descriptor and never
// registered.
func regeneratedVerificationParams(t *testing.T) protoreflect.MessageDescriptor {
	t.Helper()
	current := (&taskv1.VerificationParamsV1{}).ProtoReflect().Descriptor()
	if current.Fields().ByNumber(verificationV1ProtocolEnabledField) != nil {
		t.Skip("these bindings already declare field 44; TestV1ProtocolEnabledFromUnknownField44 covers them")
	}
	file := protodesc.ToFileDescriptorProto(current.ParentFile())
	var message *descriptorpb.DescriptorProto
	for _, m := range file.GetMessageType() {
		if m.GetName() == string(current.Name()) {
			message = m
		}
	}
	if message == nil {
		t.Fatalf("message %s is not a top-level message of %s", current.Name(), file.GetName())
	}
	message.Field = append(message.Field, &descriptorpb.FieldDescriptorProto{
		Name:     ptr("v1_protocol_enabled"),
		JsonName: ptr("v1ProtocolEnabled"),
		Number:   ptr(int32(verificationV1ProtocolEnabledField)),
		Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
		Type:     descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(),
	})
	regenerated, err := protodesc.NewFile(file, protoregistry.GlobalFiles)
	if err != nil {
		t.Fatal(err)
	}
	md := regenerated.Messages().ByName(current.Name())
	if md.Fields().ByNumber(verificationV1ProtocolEnabledField) == nil {
		t.Fatal("field 44 was not declared")
	}
	return md
}

func ptr[T any](v T) *T { return &v }

func field44Unknown(on bool) protoreflect.RawFields {
	var b []byte
	b = protowire.AppendTag(b, verificationV1ProtocolEnabledField, protowire.VarintType)
	v := uint64(0)
	if on {
		v = 1
	}
	return protowire.AppendVarint(b, v)
}

// After the bindings are regenerated with field 44 declared, the flag is decoded into the declared
// field and is no longer an unknown field. The reader takes it from the declared field, and the
// declared field wins over a stray unknown copy.
func TestV1ProtocolEnabledAfterBindingsDeclareField44(t *testing.T) {
	md := regeneratedVerificationParams(t)
	fd := md.Fields().ByNumber(verificationV1ProtocolEnabledField)
	for _, want := range []bool{false, true} {
		// Decoded from the chain's bytes by the regenerated bindings.
		m := dynamicpb.NewMessage(md)
		if err := proto.Unmarshal(field44Unknown(want), m.Interface()); err != nil {
			t.Fatal(err)
		}
		if len(m.GetUnknown()) != 0 || m.Get(fd).Bool() != want {
			t.Fatalf("the regenerated bindings did not decode field 44 into the declared field")
		}
		if got := v1ProtocolEnabledInMessage(m); got != want {
			t.Fatalf("declared field 44 = %v, read %v", want, got)
		}
		// A declared value and an unknown copy that disagree: the declared field decides.
		both := dynamicpb.NewMessage(md)
		both.Set(fd, protoreflect.ValueOfBool(want))
		both.SetUnknown(field44Unknown(!want))
		if got := v1ProtocolEnabledInMessage(both); got != want {
			t.Fatalf("declared %v with unknown %v: read %v, want the declared value", want, !want, got)
		}
	}
	if v1ProtocolEnabledInMessage(dynamicpb.NewMessage(md)) {
		t.Fatal("an unset declared field read as V1 on")
	}
	if v1ProtocolEnabledInMessage(nil) {
		t.Fatal("a nil message read as V1 on")
	}
}
