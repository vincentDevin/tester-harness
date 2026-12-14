//go:build noprotobuf

package grpcschema

import (
	"errors"
	"testing"
)

// Without the runtime every call says to pass the message as bytes.
func TestNoRuntime(t *testing.T) {
	t.Parallel()
	if Runtime {
		t.Error("a noprotobuf build claims the runtime")
	}
	if _, err := Load("x.protoset"); !errors.Is(err, ErrNoRuntime) {
		t.Errorf("Load = %v", err)
	}
	var s *Set
	if _, err := s.Method("a.B/C"); !errors.Is(err, ErrNoRuntime) {
		t.Errorf("Method = %v", err)
	}
	var m *Method
	if _, err := m.Encode(nil); !errors.Is(err, ErrNoRuntime) {
		t.Errorf("Encode = %v", err)
	}
	if _, err := m.Decode(nil); !errors.Is(err, ErrNoRuntime) {
		t.Errorf("Decode = %v", err)
	}
	if _, _, err := m.Cases(nil); !errors.Is(err, ErrNoRuntime) {
		t.Errorf("Cases = %v", err)
	}
	if m.ClientStreaming() || m.ServerStreaming() {
		t.Error("a method of no schema streams")
	}
}
