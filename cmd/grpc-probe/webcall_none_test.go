//go:build noprotobuf

package main

import (
	"strings"
	"testing"
)

// A build without the protobuf runtime takes no schema, and says to pass
// the message as bytes.
func TestWebCallWithoutTheRuntime(t *testing.T) {
	t.Parallel()
	res, code := runWebCall(t, "-plaintext", "-protoset=x.protoset", "127.0.0.1:1", "a.B/C")
	if code != 1 || !strings.Contains(res.Error, "data_base64") {
		t.Errorf("result = %+v, exit %d", res, code)
	}
}
