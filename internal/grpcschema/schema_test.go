//go:build !noprotobuf

package grpcschema

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// TestSetFile writes a descriptor set for a small service to dir, as two
// files (one importing the other), and returns its path.
func writeTestSet(t *testing.T, dir string) string {
	t.Helper()
	str, i32, msg := descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(), descriptorpb.FieldDescriptorProto_TYPE_INT32.Enum(),
		descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum()
	opt, rep := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	field := func(name string, n int32, typ *descriptorpb.FieldDescriptorProto_Type, label *descriptorpb.FieldDescriptorProto_Label, ref string) *descriptorpb.FieldDescriptorProto {
		f := &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(n), Type: typ, Label: label, JsonName: proto.String(name)}
		if ref != "" {
			f.TypeName = proto.String(ref)
		}
		return f
	}
	common := &descriptorpb.FileDescriptorProto{
		Name: proto.String("test/v1/common.proto"), Package: proto.String("test.v1"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{{Name: proto.String("Inner"), Field: []*descriptorpb.FieldDescriptorProto{
			field("ok", 1, descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(), opt, ""),
		}}},
	}
	svc := &descriptorpb.FileDescriptorProto{
		Name: proto.String("test/v1/svc.proto"), Package: proto.String("test.v1"), Syntax: proto.String("proto3"),
		Dependency: []string{"test/v1/common.proto"},
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: proto.String("Req"), Field: []*descriptorpb.FieldDescriptorProto{
				field("name", 1, str, opt, ""), field("n", 2, i32, opt, ""), field("tags", 3, str, rep, ""),
				field("inner", 4, msg, opt, ".test.v1.Inner"), field("items", 5, msg, rep, ".test.v1.Inner"),
				field("byname", 6, msg, rep, ".test.v1.Req.BynameEntry"),
			}, NestedType: []*descriptorpb.DescriptorProto{{
				Name:    proto.String("BynameEntry"),
				Field:   []*descriptorpb.FieldDescriptorProto{field("key", 1, str, opt, ""), field("value", 2, msg, opt, ".test.v1.Inner")},
				Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)},
			}}},
			{Name: proto.String("Resp"), Field: []*descriptorpb.FieldDescriptorProto{field("greeting", 1, str, opt, "")}},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Svc"), Method: []*descriptorpb.MethodDescriptorProto{
			{Name: proto.String("Get"), InputType: proto.String(".test.v1.Req"), OutputType: proto.String(".test.v1.Resp")},
			{Name: proto.String("Watch"), InputType: proto.String(".test.v1.Req"), OutputType: proto.String(".test.v1.Resp"), ServerStreaming: proto.Bool(true)},
		}}},
	}
	data, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{common, svc}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "svc.protoset")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEncodeAndDecodeBySchema(t *testing.T) {
	t.Parallel()
	path := writeTestSet(t, t.TempDir())
	set, err := Load(path, path)
	if err != nil {
		t.Fatal(err)
	}
	get, err := set.Method("/test.v1.Svc/Get")
	if err != nil {
		t.Fatal(err)
	}
	if get.ClientStreaming() || get.ServerStreaming() {
		t.Error("Get is unary")
	}
	b, err := get.Encode([]byte(`{"name":"bob","n":7,"tags":["a","b"],"inner":{"ok":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	// The request reads back as the message it was written from.
	again := dynamicpb.NewMessage(get.desc.Input())
	if err := proto.Unmarshal(b, again); err != nil {
		t.Fatal(err)
	}
	if js, _ := protojson.Marshal(again); strings.ReplaceAll(string(js), " ", "") != `{"name":"bob","n":7,"tags":["a","b"],"inner":{"ok":true}}` {
		t.Errorf("encoded %x reads back as %s", b, js)
	}
	reply, err := get.Decode([]byte{0x0a, 2, 'h', 'i'})
	if err != nil || strings.ReplaceAll(string(reply), " ", "") != `{"greeting":"hi"}` {
		t.Errorf("decoded %s, %v", reply, err)
	}
	watch, err := set.Method("test.v1.Svc/Watch")
	if err != nil || !watch.ServerStreaming() {
		t.Errorf("Watch = %v, %v", watch, err)
	}
	if _, err := get.Encode([]byte(`{"nope":1}`)); err == nil {
		t.Error("a request with an unknown field was encoded")
	}
	if _, err := get.Decode([]byte{0x0a, 9}); err == nil {
		t.Error("a cut reply was decoded")
	}
}

// A message holding fields its schema does not name is found, at any depth:
// in a message field, a list of messages or a map of them.
func TestHasUnknown(t *testing.T) {
	t.Parallel()
	set, err := Load(writeTestSet(t, t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	get, _ := set.Method("test.v1.Svc/Get")
	for want, b := range map[bool][][]byte{
		true: {
			{0x48, 0x01},                                          // 9: 1 at the top
			{0x22, 0x02, 0x48, 0x01},                              // inner {9: 1}
			{0x2a, 0x00, 0x2a, 0x02, 0x48, 0x01},                  // items [{}, {9: 1}]
			{0x32, 0x07, 0x0a, 0x01, 'k', 0x12, 0x02, 0x48, 0x01}, // byname {k: {9: 1}}
			{0x0a, 0x00, 0x48, 0x01},                              // name "", then 9: 1
		},
		false: {
			{0x22, 0x02, 0x08, 0x01},                              // inner {ok: true}
			{0x2a, 0x02, 0x08, 0x01},                              // items [{ok: true}]
			{0x32, 0x07, 0x0a, 0x01, 'k', 0x12, 0x02, 0x08, 0x01}, // byname {k: {ok: true}}
			{0x1a, 0x01, 'a'},                                     // tags ["a"]
		},
	} {
		for _, wire := range b {
			msg := dynamicpb.NewMessage(get.desc.Input())
			if err := proto.Unmarshal(wire, msg); err != nil {
				t.Fatalf("%x: %v", wire, err)
			}
			if got := hasUnknown(msg); got != want {
				t.Errorf("hasUnknown(%x) = %v", wire, got)
			}
		}
	}
	// A reply with a field of the wrong type is refused, not shown without it.
	if _, err := get.Decode([]byte{0x08, 0x01}); err == nil {
		t.Error("a reply with a varint where its schema has a string was decoded")
	}
}

func TestLoadRefusals(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	set, err := Load(writeTestSet(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"test.v1.Svc/Nope", "test.v1.Req", "nothing"} {
		if _, err := set.Method(name); err == nil {
			t.Errorf("method %q was found", name)
		}
	}
	junk := filepath.Join(dir, "junk")
	_ = os.WriteFile(junk, []byte{0xff, 0xff, 0xff}, 0o600)
	big := filepath.Join(dir, "big")
	_ = os.WriteFile(big, make([]byte, MaxSetBytes+1), 0o600)
	// A set whose file imports one it does not carry.
	orphan := filepath.Join(dir, "orphan")
	data, _ := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{{
		Name: proto.String("a.proto"), Dependency: []string{"missing.proto"}}}})
	_ = os.WriteFile(orphan, data, 0o600)
	for name, paths := range map[string][]string{
		"none": nil, "missing": {filepath.Join(dir, "absent")}, "not a set": {junk}, "too large": {big}, "an import missing": {orphan},
	} {
		if _, err := Load(paths...); err == nil {
			t.Errorf("%s: loaded", name)
		}
	}
	if !Runtime {
		t.Error("this build has the runtime")
	}
}
