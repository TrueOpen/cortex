package devex

import (
	"crypto/sha256"
	"fmt"
	"github.com/google/go-cmp/cmp"
	"go/parser"
	"go/token"
	"google.golang.org/protobuf/testing/protocmp"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	_ "github.com/TrueOpen/cortex/proto/cortex/v1"
	_ "github.com/TrueOpen/cortex/proto/hub/v1"
	_ "github.com/TrueOpen/cortex/proto/nexus/v1"
	_ "github.com/TrueOpen/cortex/proto/shared/v1"
	_ "github.com/TrueOpen/cortex/proto/task/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
)

func TestChainBindingsMatchReleasedDescriptor(t *testing.T) {
	data, err := os.ReadFile("../../proto/testdata/wire-v0.6.3.binpb")
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != "5b46a8a041992811e6cf2be799d41bddf12856c03f268382bc72b14dddab18be" {
		t.Fatalf("pinned wire descriptor changed: %s", got)
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, expected := range set.File {
		name := expected.GetName()
		if !strings.HasPrefix(name, "hub/v1/") && !strings.HasPrefix(name, "task/v1/") && !strings.HasPrefix(name, "shared/v1/") && !strings.HasPrefix(name, "nexus/v1/") {
			continue
		}
		// Builder-to-Builder replication (SyncRequest): Cortex is not a party
		// to it and ingress.proto does not import it, so wiregen does not
		// generate it.
		if name == "nexus/v1/builder_sync.proto" {
			continue
		}
		// C4 candidate files are checked against the candidate descriptor in
		// TestC4CandidateBindingsMatchCandidateDescriptor.
		if c4CandidateFile(name) {
			continue
		}
		actual, err := protoregistry.GlobalFiles.FindFileByPath(name)
		if err != nil {
			t.Errorf("missing released binding %s: %v", name, err)
			continue
		}
		want := proto.Clone(expected).(*descriptorpb.FileDescriptorProto)
		want.SourceCodeInfo = nil
		// Buf adds file-level compiler metadata (field 8042), omitted by protoc.
		want.ProtoReflect().SetUnknown(nil)
		applyCandidateDescriptorOverlay(want)
		got := protodesc.ToFileDescriptorProto(actual)
		got.SourceCodeInfo = nil
		if !proto.Equal(want, got) {
			t.Fatalf("binding descriptor differs from the pinned wire descriptor: %s\n%s", name, cmp.Diff(want, got, protocmp.Transform()))
		}
		checked++
	}
	if checked < 40 {
		t.Fatalf("unexpectedly small descriptor coverage: %d", checked)
	}
}

// applyCandidateDescriptorOverlay adds, onto the pinned v0.6.3
// nexus/v1/dispatch.proto descriptor, the one change of the unreleased wire
// this module builds against that the bindings carry: DispatchOfferV1 gains
// inline_input = 3 and reserves field 4 (and the name
// inline_input_media_type). Every other message, and every other file, must
// still equal the released descriptor exactly. It goes away, with the
// `replace` line in go.mod, when the wire release that carries the field is
// tagged and proto/testdata holds its descriptor (see proto/CHAIN_BINDINGS.md).
func applyCandidateDescriptorOverlay(want *descriptorpb.FileDescriptorProto) {
	if want.GetName() != "nexus/v1/dispatch.proto" {
		return
	}
	var base64BytesOpts *descriptorpb.FieldOptions
	for _, msg := range want.MessageType {
		if msg.GetName() == "DispatchInputResponseV1" {
			for _, f := range msg.Field {
				if f.GetNumber() == 5 && f.Options != nil {
					base64BytesOpts = proto.Clone(f.Options).(*descriptorpb.FieldOptions)
				}
			}
		}
	}
	for _, msg := range want.MessageType {
		if msg.GetName() != "DispatchOfferV1" || len(msg.Field) != 2 {
			continue
		}
		msg.Field = append(msg.Field, &descriptorpb.FieldDescriptorProto{
			Name:     proto.String("inline_input"),
			Number:   proto.Int32(3),
			Label:    descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(),
			Type:     descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(),
			JsonName: proto.String("inlineInput"),
			Options:  base64BytesOpts,
		})
		msg.ReservedRange = append(msg.ReservedRange, &descriptorpb.DescriptorProto_ReservedRange{Start: proto.Int32(4), End: proto.Int32(5)})
		msg.ReservedName = append(msg.ReservedName, "inline_input_media_type")
	}
}

func TestVendoredChainBindingsKeepImportsLocalised(t *testing.T) {
	err := filepath.WalkDir("../../proto", func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".pb.go") || strings.Contains(filepath.ToSlash(path), "/cortex/") {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, spec := range file.Imports {
			name, err := strconv.Unquote(spec.Path.Value)
			if err != nil {
				return err
			}
			if !strings.Contains(name, ".") || strings.HasPrefix(name, "google.golang.org/protobuf/") || strings.HasPrefix(name, "github.com/TrueOpen/cortex/proto/") {
				continue
			}
			t.Errorf("unlocalised binding import %q in %s", name, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The C4 candidate overlay (proto/CHAIN_BINDINGS.md "C4 candidate overlay").
// These files are generated by `wiregen -c4-candidate` from the unreleased C4
// wire candidate descriptor and must equal it exactly. Of them only
// task/v1/msg_verification.proto exists in the release; the candidate may add
// to it but must keep every released message and enum byte-for-byte, which
// TestC4CandidateKeepsReleasedMsgVerification asserts. All of this goes away
// when the wire release carrying C1/C2/C4 is tagged: regenerate every binding
// from that release, delete wire-c4-candidate.binpb, the -c4-candidate mode of
// wiregen and these two tests.
const c4CandidateDescriptorSHA256 = "f0a4c8c965a8c0eafe8f1a029d75b66229c89d1a3b2b1db7c7c8be6f5e22431d"

var c4CandidateFiles = []string{
	"cortex/v1/audit_key.proto",
	"nexus/v1/audit_material.proto",
	"task/v1/msg_verification.proto",
	"task/v1/query_v1_material.proto",
	"task/v1/v1_audit.proto",
	"task/v1/v1_consequence.proto",
}

func c4CandidateFile(name string) bool {
	for _, f := range c4CandidateFiles {
		if f == name {
			return true
		}
	}
	return false
}

func loadDescriptorSet(t *testing.T, path, sum string) map[string]*descriptorpb.FileDescriptorProto {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(data)); got != sum {
		t.Fatalf("pinned descriptor %s changed: %s", path, got)
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	out := map[string]*descriptorpb.FileDescriptorProto{}
	for _, f := range set.File {
		out[f.GetName()] = f
	}
	return out
}

func TestC4CandidateBindingsMatchCandidateDescriptor(t *testing.T) {
	candidate := loadDescriptorSet(t, "../../proto/testdata/wire-c4-candidate.binpb", c4CandidateDescriptorSHA256)
	for _, name := range c4CandidateFiles {
		expected := candidate[name]
		if expected == nil {
			t.Fatalf("candidate descriptor lacks %s", name)
		}
		actual, err := protoregistry.GlobalFiles.FindFileByPath(name)
		if err != nil {
			t.Fatalf("missing candidate binding %s: %v", name, err)
		}
		want := proto.Clone(expected).(*descriptorpb.FileDescriptorProto)
		want.SourceCodeInfo = nil
		want.ProtoReflect().SetUnknown(nil)
		got := protodesc.ToFileDescriptorProto(actual)
		got.SourceCodeInfo = nil
		if !proto.Equal(want, got) {
			t.Fatalf("binding differs from the C4 candidate descriptor: %s\n%s", name, cmp.Diff(want, got, protocmp.Transform()))
		}
	}
	// Every type outside the candidate files that a candidate message reaches
	// (transitively, through fields) must be defined identically in the
	// candidate and in the release, so the released bindings it resolves to
	// encode exactly what the candidate contract encodes.
	released := loadDescriptorSet(t, "../../proto/testdata/wire-v0.6.3.binpb", "5b46a8a041992811e6cf2be799d41bddf12856c03f268382bc72b14dddab18be")
	candTypes, candOwner := indexTypes(candidate)
	relTypes, _ := indexTypes(released)
	seen := map[string]bool{}
	var walk func(string)
	walk = func(full string) {
		if seen[full] || strings.HasPrefix(full, ".google.protobuf.") {
			return
		}
		seen[full] = true
		def, ok := candTypes[full]
		if !ok {
			t.Fatalf("candidate type %s is undefined", full)
		}
		if !c4CandidateFile(candOwner[full]) {
			rel, ok := relTypes[full]
			if !ok {
				t.Fatalf("type %s reached from a C4 candidate file is not released", full)
			}
			if !proto.Equal(rel, def) && !candidateOnlyAddsEnumValues(full, rel, def) {
				t.Fatalf("type %s differs between the release and the C4 candidate", full)
			}
		}
		if msg, ok := def.(*descriptorpb.DescriptorProto); ok {
			for _, f := range msg.Field {
				if f.GetTypeName() != "" {
					walk(f.GetTypeName())
				}
			}
		}
	}
	for _, name := range c4CandidateFiles {
		file := candidate[name]
		for _, m := range file.MessageType {
			walk("." + file.GetPackage() + "." + m.GetName())
		}
	}
}

// c4AdditiveEnumValues lists the enum values the C4 candidate adds to a
// released enum that a C4 candidate message reaches. An open proto3 enum
// encodes an added value exactly as the released binding does (as its number),
// so the released binding still encodes what the candidate encodes; only these
// listed values may differ, every released value must stay as it is.
//
// wire b9a10d1: DISPATCH_REJECT_CODE_V1_MODEL_V1_AUDIT_UNSUPPORTED = 46, reached
// through a task.v1.msg_verification message's reject_code.
var c4AdditiveEnumValues = map[string][]int32{
	".task.v1.DispatchRejectCodeV1": {46},
}

func candidateOnlyAddsEnumValues(full string, released, candidate proto.Message) bool {
	extra, listed := c4AdditiveEnumValues[full]
	rel, ok1 := released.(*descriptorpb.EnumDescriptorProto)
	cand, ok2 := candidate.(*descriptorpb.EnumDescriptorProto)
	if !listed || !ok1 || !ok2 {
		return false
	}
	trimmed := proto.Clone(cand).(*descriptorpb.EnumDescriptorProto)
	trimmed.Value = nil
	removed := 0
	for _, v := range cand.Value {
		if slices.Contains(extra, v.GetNumber()) {
			removed++
			continue
		}
		trimmed.Value = append(trimmed.Value, v)
	}
	return removed == len(extra) && proto.Equal(rel, trimmed)
}

// indexTypes maps every top-level and nested message and enum by full name.
func indexTypes(files map[string]*descriptorpb.FileDescriptorProto) (map[string]proto.Message, map[string]string) {
	types, owner := map[string]proto.Message{}, map[string]string{}
	var addMsg func(file, prefix string, m *descriptorpb.DescriptorProto)
	addMsg = func(file, prefix string, m *descriptorpb.DescriptorProto) {
		full := prefix + "." + m.GetName()
		types[full], owner[full] = m, file
		for _, n := range m.NestedType {
			addMsg(file, full, n)
		}
		for _, e := range m.EnumType {
			types[full+"."+e.GetName()], owner[full+"."+e.GetName()] = e, file
		}
	}
	for name, f := range files {
		prefix := "." + f.GetPackage()
		for _, m := range f.MessageType {
			addMsg(name, prefix, m)
		}
		for _, e := range f.EnumType {
			types[prefix+"."+e.GetName()], owner[prefix+"."+e.GetName()] = e, name
		}
	}
	return types, owner
}

func TestC4CandidateKeepsReleasedMsgVerification(t *testing.T) {
	released := loadDescriptorSet(t, "../../proto/testdata/wire-v0.6.3.binpb", "5b46a8a041992811e6cf2be799d41bddf12856c03f268382bc72b14dddab18be")
	candidate := loadDescriptorSet(t, "../../proto/testdata/wire-c4-candidate.binpb", c4CandidateDescriptorSHA256)
	const name = "task/v1/msg_verification.proto"
	old, now := released[name], candidate[name]
	messages := map[string]*descriptorpb.DescriptorProto{}
	for _, m := range now.MessageType {
		messages[m.GetName()] = m
	}
	for _, m := range old.MessageType {
		if !proto.Equal(m, messages[m.GetName()]) {
			t.Fatalf("released message %s changed in the C4 candidate", m.GetName())
		}
	}
	enums := map[string]*descriptorpb.EnumDescriptorProto{}
	for _, e := range now.EnumType {
		enums[e.GetName()] = e
	}
	for _, e := range old.EnumType {
		if !proto.Equal(e, enums[e.GetName()]) {
			t.Fatalf("released enum %s changed in the C4 candidate", e.GetName())
		}
	}
	deps := map[string]bool{}
	for _, d := range now.Dependency {
		deps[d] = true
	}
	for _, d := range old.Dependency {
		if !deps[d] {
			t.Fatalf("C4 candidate drops released dependency %s", d)
		}
	}
}
