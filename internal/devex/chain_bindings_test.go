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
	"strconv"
	"strings"
	"testing"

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
