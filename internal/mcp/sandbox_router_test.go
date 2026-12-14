package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func TestSandboxRouterPlacesCallsInTheEngagementSandbox(t *testing.T) {
	s := NewServer(zap.NewNop())
	type routed struct {
		eng    int64
		create bool
	}
	var calls []routed
	var seen []string
	s.SetSandboxRouter(func(ctx context.Context, engID int64, create bool) (context.Context, error) {
		calls = append(calls, routed{engID, create})
		if engID == 13 {
			return ctx, errors.New("docker down")
		}
		return sandbox.WithConfig(ctx, sandbox.Config{Enabled: true, ContainerName: "eng-box"}), nil
	})
	record := func(ctx context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
		c, _ := sandbox.ConfigFromContext(ctx)
		seen = append(seen, c.ContainerName)
		return &toolapi.ToolResult{}, nil
	}
	s.RegisterTool(toolapi.Tool{Name: "nmap"}, record)
	s.RegisterTool(toolapi.Tool{Name: ToolTmuxCapture}, record)

	conn := newConnection("c1", "", transportStreamableHTTP, "", time.Now())
	conn.Bind(4, "tA", "a.example.com", sandbox.Scope{})
	ctx := WithConnection(context.Background(), conn)
	for _, tool := range []string{"nmap", ToolTmuxCapture} {
		if _, _, err := s.executeTool(ctx, tool, nil, execSourceMCPExternal, conn); err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
	}
	if len(calls) != 2 || calls[0] != (routed{4, true}) || calls[1] != (routed{4, false}) {
		t.Fatalf("router calls = %+v: execution tools create the sandbox, control-plane tools only attach", calls)
	}
	if seen[0] != "eng-box" || seen[1] != "eng-box" {
		t.Fatalf("handlers should run with the engagement sandbox config, saw %v", seen)
	}

	conn.Bind(13, "tA", "a.example.com", sandbox.Scope{})
	if _, _, err := s.executeTool(ctx, "nmap", nil, execSourceMCPExternal, conn); err == nil {
		t.Fatal("when the engagement sandbox cannot be provided the call must fail, not fall back to a shared sandbox")
	}
}
