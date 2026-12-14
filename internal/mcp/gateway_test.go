package mcp

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

func okHandler(_ context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
}

func TestAllowedToolForACL(t *testing.T) {
	if !allowedToolForACL(nil, "nmap") {
		t.Error("empty ACL should allow all")
	}
	if allowedToolForACL([]string{"httpx"}, "nmap") {
		t.Error("nmap not in ACL should be denied")
	}
	if !allowedToolForACL([]string{"nmap"}, "nmap") {
		t.Error("nmap in ACL should be allowed")
	}
	// Control-plane built-ins are exempt from the ACL, exactly as on the wire path.
	if !allowedToolForACL([]string{"httpx"}, "start_engagement") {
		t.Error("always-allowed control-plane tool should be exempt")
	}
}

func TestToolDefsForContext(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: "nmap", Description: "scan"}, okHandler)
	s.RegisterTool(toolapi.Tool{Name: "httpx", Description: "probe"}, okHandler)

	// No ACL → both visible.
	if got := len(s.ToolDefsForContext(context.Background())); got != 2 {
		t.Errorf("no ACL: %d defs, want 2", got)
	}
	// ACL → only the listed tool.
	ctx := WithDefaultToolACL(context.Background(), []string{"nmap"})
	defs := s.ToolDefsForContext(ctx)
	if len(defs) != 1 || defs[0].Name != "nmap" {
		t.Errorf("ACL [nmap]: got %+v, want only nmap", defs)
	}
}

func TestCallToolFromGatewayEnforcesACL(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: "nmap"}, okHandler)
	s.RegisterTool(toolapi.Tool{Name: "httpx"}, okHandler)

	// Allowed: nmap is in the ACL.
	ctx := WithDefaultToolACL(context.Background(), []string{"nmap"})
	if res, _, err := s.CallToolFromGateway(ctx, nil, "nmap", nil); err != nil || res == nil {
		t.Fatalf("allowed call = (%v,%v), want result", res, err)
	}
	// Denied: httpx is not in the ACL.
	if _, _, err := s.CallToolFromGateway(ctx, nil, "httpx", nil); err == nil {
		t.Fatal("denied call = nil error, want ACL rejection")
	}
	// Unknown tool surfaces a not-found error, not a panic.
	if _, _, err := s.CallToolFromGateway(context.Background(), nil, "nope", nil); err == nil {
		t.Fatal("unknown tool = nil error, want not-found")
	}
}
