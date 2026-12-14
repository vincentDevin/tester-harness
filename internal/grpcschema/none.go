//go:build noprotobuf

// Package grpcschema, in a build without the protobuf runtime: there is no
// schema to encode by, and every call says to pass the message as bytes.
package grpcschema

import (
	"encoding/json"

	"tester-harness/internal/grpcwire"
)

// Runtime says whether this build can encode by a schema.
const Runtime = false

// Set is the services and messages of descriptor sets: none in this build.
type Set struct{}

// Load reports that this build reads no descriptor sets.
func Load(...string) (*Set, error) { return nil, ErrNoRuntime }

// Method is one method of a service: none in this build.
type Method struct{}

// Method reports that this build has no schema.
func (*Set) Method(string) (*Method, error) { return nil, ErrNoRuntime }

// ClientStreaming and ServerStreaming are false in this build.
func (*Method) ClientStreaming() bool { return false }
func (*Method) ServerStreaming() bool { return false }

// Encode reports that this build has no schema.
func (*Method) Encode([]byte) ([]byte, error) { return nil, ErrNoRuntime }

// Decode reports that this build has no schema.
func (*Method) Decode([]byte) (json.RawMessage, error) { return nil, ErrNoRuntime }

// Cases reports that this build has no schema.
func (*Method) Cases([]byte) ([]grpcwire.Case, bool, error) { return nil, false, ErrNoRuntime }
