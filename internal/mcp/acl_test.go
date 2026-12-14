package mcp

import (
	"context"
	"sync"
	"testing"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"
	"go.uber.org/zap"

	"tester-harness/internal/sandbox"
)

func dummyHandler(_ context.Context, _ map[string]interface{}) (*ToolResult, error) {
	return &ToolResult{}, nil
}

func TestAllowedTool(t *testing.T) {
	// nil connection (agent loop) ⇒ everything allowed.
	if !allowedTool(nil, "nmap") {
		t.Error("nil conn should allow all tools")
	}

	// Bound connection with no ACL ⇒ everything allowed.
	c := newConnection("c1", "", "http", "", time.Now())
	if !allowedTool(c, "nmap") {
		t.Error("no ACL should allow all tools")
	}

	// With an ACL: only listed offensive tools + always-allowed control-plane.
	c.SetToolACL([]string{"nmap", "httpx"})
	if !allowedTool(c, "nmap") {
		t.Error("nmap is in the ACL — should be allowed")
	}
	if allowedTool(c, "metasploit") {
		t.Error("metasploit is not in the ACL — should be denied")
	}
	if !allowedTool(c, "start_engagement") {
		t.Error("built-in control-plane tools must always be allowed")
	}

	// Clearing the ACL re-allows everything.
	c.SetToolACL(nil)
	if !allowedTool(c, "metasploit") {
		t.Error("cleared ACL should allow all tools")
	}
}

// TestOSINTToolsReconGated pins that osint_sweep + the research tools are
// recon-role-gated (not always-allowed control-plane), unlike discovery_sweep.
func TestOSINTToolsReconGated(t *testing.T) {
	c := newConnection("c", "", "http", "", time.Now())
	c.SetToolACL([]string{"subfinder"}) // a role that does NOT list the osint tools
	for _, tool := range []string{"osint_sweep", "research_append", "research_get"} {
		if allowedTool(c, tool) {
			t.Errorf("%s should be gated (not in the ACL, not always-allowed)", tool)
		}
	}
	// discovery_sweep stays always-allowed control-plane.
	if !allowedTool(c, "discovery_sweep") {
		t.Error("discovery_sweep should remain always-allowed")
	}
	// A role that lists the osint tools can call them.
	c.SetToolACL([]string{"osint_sweep", "research_get"})
	if !allowedTool(c, "osint_sweep") || !allowedTool(c, "research_get") {
		t.Error("a role listing the osint tools should be allowed to call them")
	}
}

// TestDefaultToolACL guards the Phase F key-role default-ACL ceiling: it is
// enforced from connect, start_engagement may refine it, and finishing the
// engagement (Unbind) restores the key default rather than re-opening full
// access.
func TestDefaultToolACL(t *testing.T) {
	c := newConnection("c1", "", "http", "", time.Now())

	// Key-role default seeded at connect ⇒ enforced immediately, before any
	// start_engagement.
	c.SetDefaultToolACL([]string{"nmap"})
	if !allowedTool(c, "nmap") {
		t.Error("nmap (in key default) should be allowed")
	}
	if allowedTool(c, "metasploit") {
		t.Error("metasploit (not in key default) should be denied at connect")
	}

	// start_engagement refines the ACL for the engagement's duration.
	c.Bind(7, "t1", "target", sandbox.Scope{})
	c.SetToolACL([]string{"sqlmap"})
	if !allowedTool(c, "sqlmap") {
		t.Error("sqlmap (engagement role) should be allowed while bound")
	}
	if allowedTool(c, "nmap") {
		t.Error("nmap is not in the engagement role — should be denied while bound")
	}

	// finish_engagement restores the KEY DEFAULT, not full access.
	c.Unbind()
	if !allowedTool(c, "nmap") {
		t.Error("after Unbind the key default (nmap) should be restored")
	}
	if allowedTool(c, "metasploit") {
		t.Error("after Unbind a role-bound key must NOT regain full access")
	}

	// A role-less key (no default) is unrestricted, and Unbind keeps it that way.
	c2 := newConnection("c2", "", "http", "", time.Now())
	if !allowedTool(c2, "metasploit") {
		t.Error("role-less key should allow all tools")
	}
	c2.Bind(8, "t2", "target", sandbox.Scope{})
	c2.SetToolACL([]string{"nmap"})
	c2.Unbind()
	if !allowedTool(c2, "metasploit") {
		t.Error("role-less key should regain full access after Unbind")
	}
}

func TestDefaultToolACLContextRoundTrip(t *testing.T) {
	ctx := context.Background()
	if DefaultToolACLFromContext(ctx) != nil {
		t.Error("no default ACL on a bare context")
	}
	ctx = WithDefaultToolACL(ctx, []string{"nmap", "httpx"})
	got := DefaultToolACLFromContext(ctx)
	if len(got) != 2 || got[0] != "nmap" || got[1] != "httpx" {
		t.Errorf("default ACL ctx round-trip mismatch: %v", got)
	}
}

// connectACL wires an in-memory MCP client to the facade's SDK server, with the
// SERVER side's context carrying conn — exactly how HandleHTTP threads the SSE
// GET's connection identity to the receiving middleware + tool handlers. This
// exercises the real tools/list + tools/call ACL path end-to-end.
func connectACL(t *testing.T, s *Server, conn *Connection) *sdk.ClientSession {
	t.Helper()
	clientT, serverT := sdk.NewInMemoryTransports()
	sctx := context.Background()
	if conn != nil {
		sctx = WithConnection(sctx, conn)
	}
	ss, err := s.sdk.Connect(sctx, serverT, nil)
	if err != nil {
		t.Fatalf("server connect: %v", err)
	}
	t.Cleanup(func() { _ = ss.Close() })

	client := sdk.NewClient(&sdk.Implementation{Name: "acl-test", Version: "0"}, nil)
	cs, err := client.Connect(context.Background(), clientT, nil)
	if err != nil {
		t.Fatalf("client connect: %v", err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestListToolsHidesDisallowed(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(Tool{Name: "nmap"}, dummyHandler)
	s.RegisterTool(Tool{Name: "metasploit"}, dummyHandler)
	s.RegisterTool(Tool{Name: "start_engagement"}, dummyHandler)

	c := newConnection("c1", "", "sse", "", time.Now())
	c.SetToolACL([]string{"nmap"})
	cs := connectACL(t, s, c)

	res, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	got := map[string]bool{}
	for _, tool := range res.Tools {
		got[tool.Name] = true
	}
	if !got["nmap"] {
		t.Error("nmap (in ACL) should be listed")
	}
	if !got["start_engagement"] {
		t.Error("built-in start_engagement should always be listed")
	}
	if got["metasploit"] {
		t.Error("metasploit (not in ACL) should be hidden")
	}
}

func TestCallToolRejectsDisallowed(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(Tool{Name: "metasploit"}, dummyHandler)

	var mu sync.Mutex
	var rejected string
	s.SetToolACLObserver(func(_ context.Context, tool, _ string) {
		mu.Lock()
		rejected = tool
		mu.Unlock()
	})

	c := newConnection("c1", "", "sse", "", time.Now())
	c.SetToolACL([]string{"nmap"})
	cs := connectACL(t, s, c)

	_, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "metasploit", Arguments: map[string]any{}})
	if err == nil {
		t.Fatal("expected an error for a disallowed tool")
	}
	mu.Lock()
	got := rejected
	mu.Unlock()
	if got != "metasploit" {
		t.Errorf("tool_acl_violation observer not fired for the rejected tool; got %q", got)
	}
}
