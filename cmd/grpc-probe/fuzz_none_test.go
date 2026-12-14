//go:build noprotobuf

package main

import (
	"strings"
	"testing"
)

func TestFuzzWithoutProtobufRuntime(t *testing.T) {
	t.Parallel()
	res, code := runFuzz(t, "-plaintext", "-protoset=unused.protoset", "127.0.0.1:1", "test.v1.Svc/Get")
	if code != 1 || !strings.Contains(res.Error, "protobuf runtime") {
		t.Fatalf("result = %+v, exit %d", res, code)
	}
}
