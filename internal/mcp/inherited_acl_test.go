package mcp

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

// sweepFixture registers a discovery_sweep wrapper that runs nmap then httpx
// through CallTool, the way the real sweeper does, and records what ran.
func sweepFixture(t *testing.T) (*Server, *[]string, *[]string) {
	t.Helper()
	s := NewServer(zap.NewNop())
	var ran, inner []string
	for _, tool := range []string{"nmap", "httpx"} {
		tool := tool
		s.RegisterTool(toolapi.Tool{Name: tool}, func(context.Context, map[string]interface{}) (*toolapi.ToolResult, error) {
			ran = append(ran, tool)
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
		})
	}
	s.RegisterTool(toolapi.Tool{Name: ToolDiscoverySweep}, func(ctx context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
		for _, tool := range []string{"nmap", "httpx"} {
			if _, _, err := s.CallTool(ctx, tool, map[string]interface{}{}); err != nil {
				inner = append(inner, tool+": "+err.Error())
			}
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "swept"}}}, nil
	})
	return s, &ran, &inner
}

func TestExemptWrapperRunsOnlyWhatTheRoleGrants(t *testing.T) {
	s, ran, refused := sweepFixture(t)
	var reported []string
	s.SetToolACLObserver(func(_ context.Context, tool, _ string) { reported = append(reported, tool) })

	conn := newConnection("c1", "", transportStreamableHTTP, "", time.Now())
	conn.SetToolACL([]string{"httpx"}) // role grants httpx, not nmap
	if _, _, err := s.executeTool(WithConnection(context.Background(), conn), ToolDiscoverySweep, nil, execSourceMCPExternal, conn); err != nil {
		t.Fatalf("the wrapper itself is control-plane and must run: %v", err)
	}
	if strings.Join(*ran, ",") != "httpx" {
		t.Errorf("inner tools run = %v, want only the role's httpx", *ran)
	}
	if len(*refused) != 1 || !strings.Contains((*refused)[0], "nmap") || !strings.Contains((*refused)[0], ToolDiscoverySweep) {
		t.Errorf("nmap should be refused, naming the wrapper; got %v", *refused)
	}
	if strings.Join(reported, ",") != "nmap" {
		t.Errorf("the refusal should reach the ACL observer, got %v", reported)
	}
}

func TestExemptWrapperUnrestrictedCallerRunsEverything(t *testing.T) {
	s, ran, refused := sweepFixture(t)
	conn := newConnection("c2", "", transportStreamableHTTP, "", time.Now())
	if _, _, err := s.executeTool(WithConnection(context.Background(), conn), ToolDiscoverySweep, nil, execSourceMCPExternal, conn); err != nil {
		t.Fatal(err)
	}
	if len(*ran) != 2 || len(*refused) != 0 {
		t.Errorf("an unrestricted caller's sweep runs every tool; ran %v refused %v", *ran, *refused)
	}
}

func TestExemptWrapperHonoursTheGatewayKeyACL(t *testing.T) {
	s, ran, _ := sweepFixture(t)
	gw := s.GatewayConnection(ClientIdentity{Key: "key:1"}, "")
	ctx := WithDefaultToolACL(context.Background(), []string{"nmap"})
	if _, _, err := s.CallToolFromGateway(ctx, gw, ToolDiscoverySweep, map[string]interface{}{}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*ran, ",") != "nmap" {
		t.Errorf("a gateway key granting only nmap should run only nmap, ran %v", *ran)
	}
}
