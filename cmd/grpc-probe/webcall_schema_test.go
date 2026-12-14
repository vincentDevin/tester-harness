//go:build !noprotobuf

package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/descriptorpb"
)

// writeProtoset writes a descriptor set for test.v1.Svc: Get(Req) returns
// (Resp), Watch streams replies, Upload streams requests.
func writeProtoset(t *testing.T) string {
	t.Helper()
	opt, str := descriptorpb.FieldDescriptorProto_LABEL_OPTIONAL.Enum(), descriptorpb.FieldDescriptorProto_TYPE_STRING.Enum()
	field := func(name string) *descriptorpb.FieldDescriptorProto {
		return &descriptorpb.FieldDescriptorProto{Name: proto.String(name), Number: proto.Int32(1), Type: str, Label: opt, JsonName: proto.String(name)}
	}
	method := func(name string, clientStream, serverStream bool) *descriptorpb.MethodDescriptorProto {
		return &descriptorpb.MethodDescriptorProto{Name: proto.String(name), InputType: proto.String(".test.v1.Req"),
			OutputType: proto.String(".test.v1.Resp"), ClientStreaming: proto.Bool(clientStream), ServerStreaming: proto.Bool(serverStream)}
	}
	file := &descriptorpb.FileDescriptorProto{
		Name: proto.String("test/v1/svc.proto"), Package: proto.String("test.v1"), Syntax: proto.String("proto3"),
		MessageType: []*descriptorpb.DescriptorProto{
			{Name: proto.String("Req"), Field: []*descriptorpb.FieldDescriptorProto{field("name")}},
			{Name: proto.String("Resp"), Field: []*descriptorpb.FieldDescriptorProto{field("greeting")}},
		},
		Service: []*descriptorpb.ServiceDescriptorProto{{Name: proto.String("Svc"), Method: []*descriptorpb.MethodDescriptorProto{
			method("Get", false, false), method("Watch", false, true), method("Upload", true, false), method("Odd", false, false),
			method("Get2", false, false),
		}}},
	}
	data, err := proto.Marshal(&descriptorpb.FileDescriptorSet{File: []*descriptorpb.FileDescriptorProto{file}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "svc.protoset")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// With the service's schema, the request is written from JSON and the reply
// read back as JSON.
func TestWebCallBySchema(t *testing.T) {
	t.Parallel()
	got := make(chan seen, 2)
	srv := httptest.NewServer(webServer(t, got))
	defer srv.Close()
	target := strings.TrimPrefix(srv.URL, "http://")
	protoset := writeProtoset(t)

	res, code := runWebCall(t, "-plaintext", "-protoset="+protoset, `-data={"name":"bob"}`, target, "test.v1.Svc/Get")
	req := <-got
	if code != 0 || !bytes.Equal(req.message, []byte{0x0a, 3, 'b', 'o', 'b'}) {
		t.Fatalf("the server got %x; result %+v", req.message, res)
	}
	if len(res.Messages) != 1 || strings.Join(strings.Fields(string(res.Messages[0].JSON)), "") != `{"greeting":"hello"}` {
		t.Errorf("messages = %+v", res.Messages)
	}
	// With no data, the request is the empty message; each streamed reply
	// is read.
	res, _ = runWebCall(t, "-plaintext", "-protoset="+protoset, target, "test.v1.Svc/Watch")
	if req := <-got; len(req.message) != 0 || len(res.Messages) != 2 {
		t.Errorf("a default request = %x, %+v", req.message, res)
	}
	// A unary method that answers with a stream is called out.
	res, _ = runWebCall(t, "-plaintext", "-protoset="+protoset, target, "test.v1.Svc/Get2")
	<-got
	if len(res.Messages) != 2 || len(res.Notes) != 1 || !strings.Contains(res.Notes[0], "unary") {
		t.Errorf("a unary method's stream = %+v", res)
	}
	// A reply the schema cannot read is read without it, and says why.
	res, _ = runWebCall(t, "-plaintext", "-protoset="+protoset, target, "test.v1.Svc/Odd")
	<-got
	if m := res.Messages; len(m) != 1 || m[0].JSON != nil || len(m[0].Fields) != 1 || m[0].Undecoded == "" {
		t.Errorf("a reply the schema cannot read = %+v", m)
	}
	for name, args := range map[string][]string{
		"a client stream": {"-plaintext", "-protoset=" + protoset, target, "test.v1.Svc/Upload"},
		"no such method":  {"-plaintext", "-protoset=" + protoset, target, "test.v1.Svc/Nope"},
		"not the message": {"-plaintext", "-protoset=" + protoset, `-data={"nope":1}`, target, "test.v1.Svc/Get"},
	} {
		if res, code := runWebCall(t, args...); code != 1 || res.Error == "" {
			t.Errorf("%s: exit %d, %+v", name, code, res)
		}
	}
}
