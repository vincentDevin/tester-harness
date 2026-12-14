//go:build !noprotobuf

package grpcschema

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"

	"tester-harness/internal/grpcwire"
)

func writeCasesSet(t *testing.T) string {
	t.Helper()
	optional := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum()
	repeated := descriptorpb.FieldDescriptorProto_LABEL_REPEATED.Enum()
	message := descriptorpb.FieldDescriptorProto_TYPE_MESSAGE.Enum()
	stringType := descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()
	int32Type := descriptorpb.FieldDescriptorProto_TYPE_INT32.Enum()
	enumType := descriptorpb.FieldDescriptorProto_TYPE_ENUM.Enum()
	field := func(name string, number int32, typ *descriptorpb.FieldDescriptorProto_Type, label *descriptorpb.FieldDescriptorProto_Label, ref string) *descriptorpb.FieldDescriptorProto {
		fd := &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(number), Type: typ, Label: label, JsonName: proto.String(name)}
		if ref != "" {
			fd.TypeName = proto.String(ref)
		}
		return fd
	}
	mapEntry := func(name string, keyType *descriptorpb.FieldDescriptorProto_Type) *descriptorpb.DescriptorProto {
		return &descriptorpb.DescriptorProto{
			Name: proto.String(name), Options: &descriptorpb.MessageOptions{MapEntry: proto.Bool(true)},
			Field: []*descriptorpb.FieldDescriptorProto{
				field("key", 1, keyType, optional, ""), field("value", 2, stringType, optional, ""),
			},
		}
	}
	node := &descriptorpb.DescriptorProto{Name: proto.String("Node"), Field: []*descriptorpb.FieldDescriptorProto{
		field("child", 1, message, optional, ".cases.v1.Node"),
	}}
	leaf := &descriptorpb.DescriptorProto{Name: proto.String("Leaf"), Field: []*descriptorpb.FieldDescriptorProto{
		field("label", 1, stringType, optional, ""),
	}}
	req := &descriptorpb.DescriptorProto{
		Name: proto.String("Req"), OneofDecl: []*descriptorpb.OneofDescriptorProto{{Name: proto.String("choice")}},
		NestedType: []*descriptorpb.DescriptorProto{
			mapEntry("LabelsEntry", stringType), mapEntry("BoolValuesEntry", descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum()),
			mapEntry("Int32ValuesEntry", int32Type), mapEntry("Int64ValuesEntry", descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum()),
			mapEntry("Uint32ValuesEntry", descriptorpb.FieldDescriptorProto_TYPE_UINT32.Enum()),
			mapEntry("Uint64ValuesEntry", descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum()),
		},
		Field: []*descriptorpb.FieldDescriptorProto{
			field("name", 1, stringType, optional, ""),
			field("count", 2, int32Type, optional, ""),
			field("tags", 3, stringType, repeated, ""),
			field("labels", 4, message, repeated, ".cases.v1.Req.LabelsEntry"),
			field("kind", 5, enumType, optional, ".cases.v1.Kind"),
			{Name: proto.String("choice_a"), Number: proto.Int32(6), Type: stringType, Label: optional, OneofIndex: proto.Int32(0), JsonName: proto.String("choiceA")},
			{Name: proto.String("choice_b"), Number: proto.Int32(7), Type: int32Type, Label: optional, OneofIndex: proto.Int32(0), JsonName: proto.String("choiceB")},
			field("node", 8, message, optional, ".cases.v1.Node"),
			field("long_value", 9, descriptorpb.FieldDescriptorProto_TYPE_INT64.Enum(), optional, ""),
			field("sint_value", 10, descriptorpb.FieldDescriptorProto_TYPE_SINT32.Enum(), optional, ""),
			field("sint64_value", 11, descriptorpb.FieldDescriptorProto_TYPE_SINT64.Enum(), optional, ""),
			field("uint32_value", 12, descriptorpb.FieldDescriptorProto_TYPE_UINT32.Enum(), optional, ""),
			field("uint64_value", 13, descriptorpb.FieldDescriptorProto_TYPE_UINT64.Enum(), optional, ""),
			field("sfixed32_value", 14, descriptorpb.FieldDescriptorProto_TYPE_SFIXED32.Enum(), optional, ""),
			field("sfixed64_value", 15, descriptorpb.FieldDescriptorProto_TYPE_SFIXED64.Enum(), optional, ""),
			field("fixed32_value", 16, descriptorpb.FieldDescriptorProto_TYPE_FIXED32.Enum(), optional, ""),
			field("fixed64_value", 17, descriptorpb.FieldDescriptorProto_TYPE_FIXED64.Enum(), optional, ""),
			field("float_value", 18, descriptorpb.FieldDescriptorProto_TYPE_FLOAT.Enum(), optional, ""),
			field("double_value", 19, descriptorpb.FieldDescriptorProto_TYPE_DOUBLE.Enum(), optional, ""),
			field("bool_value", 20, descriptorpb.FieldDescriptorProto_TYPE_BOOL.Enum(), optional, ""),
			field("bytes_value", 21, descriptorpb.FieldDescriptorProto_TYPE_BYTES.Enum(), optional, ""),
			field("leaf", 22, message, optional, ".cases.v1.Leaf"),
			field("bool_values", 23, message, repeated, ".cases.v1.Req.BoolValuesEntry"),
			field("int32_values", 24, message, repeated, ".cases.v1.Req.Int32ValuesEntry"),
			field("int64_values", 25, message, repeated, ".cases.v1.Req.Int64ValuesEntry"),
			field("uint32_values", 26, message, repeated, ".cases.v1.Req.Uint32ValuesEntry"),
			field("uint64_values", 27, message, repeated, ".cases.v1.Req.Uint64ValuesEntry"),
		},
	}
	file := &descriptorpb.FileDescriptorProto{
		Name: proto.String("cases/v1/svc.proto"), Package: proto.String("cases.v1"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{req, node, leaf},
		EnumType: []*descriptorpb.EnumDescriptorProto{{Name: proto.String("Kind"), Value: []*descriptorpb.EnumValueDescriptorProto{
			{Name: proto.String("ZERO"), Number: proto.Int32(0)}, {Name: proto.String("READY"), Number: proto.Int32(1)},
			{Name: proto.String("MAX"), Number: proto.Int32(1<<31 - 1)},
		}}},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Svc"), Method: []*descriptorpb.MethodDescriptorProto{{
			Name: proto.String("Fuzz"), InputType: proto.String(".cases.v1.Req"), OutputType: proto.String(".cases.v1.Req"),
		}}}},
	}
	data, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{file}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "cases.protoset")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestMethodCasesCoverSchemaEdges(t *testing.T) {
	t.Parallel()
	set, err := Load(writeCasesSet(t))
	if err != nil {
		t.Fatal(err)
	}
	method, err := set.Method("cases.v1.Svc/Fuzz")
	if err != nil {
		t.Fatal(err)
	}
	cases, limited, err := method.Cases([]byte(`{"name":"seed","count":5,"tags":["one"],"labels":{"x":"y"},"kind":"READY","choiceA":"a","node":{}}`))
	if err != nil {
		t.Fatal(err)
	}
	if limited {
		t.Fatal("small descriptor case set was limited")
	}
	names := make(map[string]grpcwire.Case, len(cases))
	for _, c := range cases {
		names[c.Name] = c
	}
	for _, name := range []string{
		"name: unset", "name: 64 KiB", "name: invalid UTF-8", "count: max int32", "count: max+1 raw varint",
		"tags: 1000 elements", "labels: up to 1000 entries", "kind: undeclared number",
		"oneof choice: choice_a and choice_b both set", "node: nested depth 64",
		"long_value: max int64", "long_value: max+1 raw varint", "uint32_value: max uint32",
		"uint32_value: max+1 raw varint", "uint64_value: max uint64", "float_value: NaN",
		"double_value: -Inf", "bool_value: true", "bytes_value: 64 KiB", "leaf: nested depth 64",
		"sint_value: min int32", "sfixed64_value: max int64", "fixed32_value: max uint32",
	} {
		if _, ok := names[name]; !ok {
			t.Errorf("missing %q", name)
		}
	}
	if len(cases) > grpcwire.MaxCases {
		t.Fatalf("got %d cases, maximum is %d", len(cases), grpcwire.MaxCases)
	}
	if !names["name: invalid UTF-8"].Malformed || !names["count: max+1 raw varint"].Malformed ||
		!names["oneof choice: choice_a and choice_b both set"].Malformed {
		t.Error("schema-invalid cases were not marked malformed")
	}

	request := method.desc.Input()
	tags := request.Fields().ByName("tags")
	msg := dynamicpb.NewMessage(request)
	if err := proto.Unmarshal(names["tags: 1000 elements"].Message, msg); err != nil || msg.Get(tags).List().Len() != 1000 {
		t.Errorf("repeated case has %d elements, err=%v", msg.Get(tags).List().Len(), err)
	}
	labels := request.Fields().ByName("labels")
	msg = dynamicpb.NewMessage(request)
	if err := proto.Unmarshal(names["labels: up to 1000 entries"].Message, msg); err != nil || msg.Get(labels).Map().Len() != 1000 {
		t.Errorf("map case has %d entries, err=%v", msg.Get(labels).Map().Len(), err)
	}
	for fieldName, wantCount := range map[string]int{"bool_values": 2, "int32_values": 1000, "int64_values": 1000,
		"uint32_values": 1000, "uint64_values": 1000} {
		fd := request.Fields().ByName(protoreflect.Name(fieldName))
		msg := dynamicpb.NewMessage(request)
		c := names[fieldName+": up to 1000 entries"]
		if err := proto.Unmarshal(c.Message, msg); err != nil || msg.Get(fd).Map().Len() != wantCount {
			t.Errorf("%s has %d entries, err=%v; want %d", fieldName, msg.Get(fd).Map().Len(), err, wantCount)
		}
	}
	kind := request.Fields().ByName("kind")
	msg = dynamicpb.NewMessage(request)
	if err := proto.Unmarshal(names["kind: undeclared number"].Message, msg); err != nil || msg.Get(kind).Enum() != 2 || kind.Enum().Values().ByNumber(msg.Get(kind).Enum()) != nil {
		t.Errorf("enum case = %v, err=%v", msg.Get(kind), err)
	}
	choice := names["oneof choice: choice_a and choice_b both set"].Message
	if !strings.Contains(string(choice), string([]byte{0x32, 0x00})) || !strings.Contains(string(choice), string([]byte{0x38, 0x00})) {
		t.Errorf("oneof case does not contain both fields: %x", choice)
	}

	node := request.Fields().ByName("node")
	child := node.Message().Fields().ByName("child")
	msg = dynamicpb.NewMessage(request)
	if err := (proto.UnmarshalOptions{RecursionLimit: 100}).Unmarshal(names["node: nested depth 64"].Message, msg); err != nil {
		t.Fatal(err)
	}
	current := msg.Get(node).Message()
	depth := 0
	for current.IsValid() {
		depth++
		if !current.Has(child) {
			break
		}
		current = current.Get(child).Message()
	}
	if depth != 64 {
		t.Errorf("nested message depth = %d, want 64", depth)
	}
}

func TestMethodCasesRejectLargeSeed(t *testing.T) {
	t.Parallel()
	set, err := Load(writeCasesSet(t))
	if err != nil {
		t.Fatal(err)
	}
	method, err := set.Method("cases.v1.Svc/Fuzz")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := method.Cases(make([]byte, grpcwire.MaxSeedBytes+1)); err == nil {
		t.Fatal("Cases accepted a seed larger than the bound")
	}
}

func TestMethodCasesReportLimit(t *testing.T) {
	t.Parallel()
	path := writeCasesSet(t)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var set descriptorpb.FileDescriptorSet
	if err := proto.Unmarshal(data, &set); err != nil {
		t.Fatal(err)
	}
	req := set.File[0].MessageType[0]
	for i := int32(0); i < 120; i++ {
		name := fmt.Sprintf("extra_%d", i)
		req.Field = append(req.Field, &descriptorpb.FieldDescriptorProto{
			Name: proto.String(name), Number: proto.Int32(100 + i), Type: descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum(),
			Label: descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), JsonName: proto.String(name),
		})
	}
	data, err = proto.Marshal(&set)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	method, err := loaded.Method("cases.v1.Svc/Fuzz")
	if err != nil {
		t.Fatal(err)
	}
	var seed strings.Builder
	seed.WriteByte('{')
	for i := 0; i < 100; i++ {
		if i > 0 {
			seed.WriteByte(',')
		}
		fmt.Fprintf(&seed, `"extra_%d":"x"`, i)
	}
	seed.WriteByte('}')
	cases, limited, err := method.Cases([]byte(seed.String()))
	if err != nil {
		t.Fatal(err)
	}
	if !limited || len(cases) != grpcwire.MaxCases {
		t.Errorf("cases=%d limited=%v; want %d and limited", len(cases), limited, grpcwire.MaxCases)
	}
}
