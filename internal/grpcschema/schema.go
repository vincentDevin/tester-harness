//go:build !noprotobuf

// Package grpcschema encodes and decodes gRPC messages by a service's
// schema: a descriptor set the operator supplies. It links the protobuf
// runtime, so only the sandbox's grpc-probe imports it. Built with the
// noprotobuf tag it has no runtime, and every call says so; messages then
// go as bytes the operator supplies.
package grpcschema

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protodesc"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/reflect/protoregistry"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/dynamicpb"
)

// Runtime says whether this build can encode by a schema.
const Runtime = true

// Set is the services and messages of one or more descriptor sets.
type Set struct{ files *protoregistry.Files }

// Load reads descriptor sets (serialized FileDescriptorSets, as protoc
// --descriptor_set_out or grpcurl -protoset-out write them). Each must name
// every file its files import.
func Load(paths ...string) (*Set, error) {
	if len(paths) == 0 {
		return nil, errors.New("grpcschema: no descriptor set")
	}
	merged := &descriptorpb.FileDescriptorSet{}
	seen := map[string]bool{}
	for _, path := range paths {
		data, err := readCapped(path)
		if err != nil {
			return nil, err
		}
		var set descriptorpb.FileDescriptorSet
		if err := proto.Unmarshal(data, &set); err != nil {
			return nil, fmt.Errorf("grpcschema: %s is not a descriptor set: %w", path, err)
		}
		for _, f := range set.GetFile() {
			if !seen[f.GetName()] {
				seen[f.GetName()] = true
				merged.File = append(merged.File, f)
			}
		}
	}
	files, err := protodesc.NewFiles(merged)
	if err != nil {
		return nil, fmt.Errorf("grpcschema: the descriptor sets: %w", err)
	}
	return &Set{files: files}, nil
}

// readCapped reads a descriptor set of at most MaxSetBytes.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // the operator names the file; the executor keeps it in the workspace
	if err != nil {
		return nil, fmt.Errorf("grpcschema: %w", err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, MaxSetBytes+1))
	if err != nil {
		return nil, fmt.Errorf("grpcschema: %s: %w", path, err)
	}
	if len(data) > MaxSetBytes {
		return nil, fmt.Errorf("grpcschema: %s is larger than %d bytes", path, MaxSetBytes)
	}
	return data, nil
}

// Method is one method of a service in a Set.
type Method struct{ desc protoreflect.MethodDescriptor }

// Method finds a method by its gRPC name, pkg.Service/Method.
func (s *Set) Method(name string) (*Method, error) {
	full := strings.TrimPrefix(name, "/")
	if i := strings.LastIndex(full, "/"); i >= 0 {
		full = full[:i] + "." + full[i+1:]
	}
	d, err := s.files.FindDescriptorByName(protoreflect.FullName(full))
	if err != nil {
		return nil, fmt.Errorf("grpcschema: no method %s in the descriptor sets", name)
	}
	md, ok := d.(protoreflect.MethodDescriptor)
	if !ok {
		return nil, fmt.Errorf("grpcschema: %s is not a method", name)
	}
	return &Method{desc: md}, nil
}

// ClientStreaming reports whether the method streams client messages.
func (m *Method) ClientStreaming() bool { return m.desc.IsStreamingClient() }

// ServerStreaming reports whether the method streams server messages.
func (m *Method) ServerStreaming() bool { return m.desc.IsStreamingServer() }

// Encode writes a request message given as protobuf JSON.
func (m *Method) Encode(message []byte) ([]byte, error) {
	msg := dynamicpb.NewMessage(m.desc.Input())
	if err := protojson.Unmarshal(message, msg); err != nil {
		return nil, fmt.Errorf("grpcschema: the request is not a %s: %w", m.desc.Input().FullName(), err)
	}
	return proto.MarshalOptions{Deterministic: true}.Marshal(msg)
}

// Decode reads a reply message as protobuf JSON. A reply with fields the
// schema does not name, or names with another type, is refused rather than
// shown without them: JSON would hide what the server sent.
func (m *Method) Decode(b []byte) (json.RawMessage, error) {
	msg := dynamicpb.NewMessage(m.desc.Output())
	if err := proto.Unmarshal(b, msg); err != nil {
		return nil, fmt.Errorf("grpcschema: the reply is not a %s: %w", m.desc.Output().FullName(), err)
	}
	if hasUnknown(msg) {
		return nil, fmt.Errorf("grpcschema: the reply has fields a %s does not have", m.desc.Output().FullName())
	}
	return protojson.Marshal(msg)
}

// hasUnknown says whether m, or a message within it, holds fields its
// schema does not name.
func hasUnknown(m protoreflect.Message) bool {
	if len(m.GetUnknown()) > 0 {
		return true
	}
	found := false
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		switch {
		case fd.IsMap() && fd.MapValue().Message() != nil:
			v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
				found = hasUnknown(mv.Message())
				return !found
			})
		case fd.IsList() && fd.Message() != nil:
			for i := range v.List().Len() {
				if found = hasUnknown(v.List().Get(i).Message()); found {
					break
				}
			}
		case !fd.IsMap() && !fd.IsList() && fd.Message() != nil:
			found = hasUnknown(v.Message())
		}
		return !found
	})
	return found
}
