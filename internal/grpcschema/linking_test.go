package grpcschema

import (
	"os/exec"
	"strings"
	"testing"
)

// Only the sandbox's gRPC prober links the protobuf runtime: the harness's
// own binaries never do.
func TestOnlyTheProberLinksProtobuf(t *testing.T) {
	t.Parallel()
	for _, bin := range []string{"harness", "harness-stdio", "harness-signoff", "harness-verify", "capture-proxy"} {
		out, err := exec.Command("go", "list", "-deps", "../../cmd/"+bin).Output()
		if err != nil {
			t.Fatalf("%s: %v", bin, err)
		}
		if strings.Contains(string(out), "google.golang.org/protobuf") {
			t.Errorf("%s links the protobuf runtime", bin)
		}
	}
	out, err := exec.Command("go", "list", "-deps", "../../cmd/grpc-probe").Output()
	if err != nil || !strings.Contains(string(out), "google.golang.org/protobuf") {
		t.Errorf("the prober does not link the protobuf runtime: %v", err)
	}
}
