package execgate

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/config"
)

func TestLocalTransportRefusedUnlessAllowed(t *testing.T) {
	skipIfNoHostEcho(t)
	e, _ := newRejectExecutor(t, []config.ToolConfig{pingerTool(true)}) // zero sandbox config = local transport
	e.SetLocalTransportAllowed(false)

	res, err := e.ExecuteTool(context.Background(), "pinger", map[string]interface{}{"target": "198.51.100.7"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "allow_local") {
		t.Fatalf("a tool on the local transport must be refused without the opt-in, got %+v %v", res, err)
	}
	res, err = e.ExecuteTool(context.Background(), "exec", map[string]interface{}{"command": "id"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "harness host") {
		t.Fatalf("exec on the local transport must be refused without the opt-in, got %+v %v", res, err)
	}

	e.SetLocalTransportAllowed(true)
	if res, err := e.ExecuteTool(context.Background(), "pinger", map[string]interface{}{"target": "198.51.100.7"}); err != nil || res.IsError {
		t.Fatalf("with the opt-in the tool runs locally, got %+v %v", res, err)
	}
}
