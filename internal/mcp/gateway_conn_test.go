package mcp

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

func TestGatewayConnectionOnePerCredential(t *testing.T) {
	s := NewServer(zap.NewNop())
	var connected []string
	s.SetConnObserver(func(c *Connection) { connected = append(connected, c.ID) }, nil)

	a1 := s.GatewayConnection(ClientIdentity{Key: "key:1", Name: "ci-bot"}, "192.0.2.10:5000")
	a2 := s.GatewayConnection(ClientIdentity{Key: "key:1", Name: "ci-bot"}, "192.0.2.10:5001")
	b := s.GatewayConnection(ClientIdentity{Key: "key:2"}, "192.0.2.11:5000")
	anon := s.GatewayConnection(ClientIdentity{}, "192.0.2.12:5000")

	if a1 != a2 {
		t.Fatal("same credential must reuse one connection")
	}
	if a1 == b {
		t.Fatal("different credentials must get different connections")
	}
	if len(connected) != 3 {
		t.Fatalf("connect observer fired %d times, want 3 (once per new client)", len(connected))
	}
	if info := a1.Info(); info.Transport != transportGateway || info.ClientName != "ci-bot" || info.ID != "rest_gateway:key:1" {
		t.Errorf("a1 info = %+v", info)
	}
	if info := b.Info(); info.ClientName != "key:2" {
		t.Errorf("name should fall back to the key, got %q", info.ClientName)
	}
	if anon.ID != "rest_gateway:anonymous" {
		t.Errorf("anonymous id = %q", anon.ID)
	}
	if n := len(s.ListConnections()); n != 3 {
		t.Errorf("ListConnections = %d, want 3", n)
	}
}

func TestGatewayConnectionsReapedWhenIdle(t *testing.T) {
	s := NewServer(zap.NewNop())
	var disconnected []string
	s.SetConnObserver(nil, func(c *Connection) { disconnected = append(disconnected, c.ID) })
	gw := s.GatewayConnection(ClientIdentity{Key: "admin"}, "")
	wire := newConnection("wire-1", "", transportStreamableHTTP, "", time.Now())
	s.addConnection(wire)

	s.reapIdleGateway(time.Now().Add(gatewayIdleTimeout - time.Minute))
	if s.GetConnection(gw.ID) == nil {
		t.Fatal("a gateway connection inside the idle window must be kept")
	}
	s.reapIdleGateway(time.Now().Add(gatewayIdleTimeout + time.Minute))
	if s.GetConnection(gw.ID) != nil {
		t.Fatal("an idle gateway connection must be reaped")
	}
	if s.GetConnection(wire.ID) == nil {
		t.Fatal("non-gateway connections are never reaped here")
	}
	if len(disconnected) != 1 || disconnected[0] != gw.ID {
		t.Errorf("disconnect observer = %v", disconnected)
	}
}

func TestCallToolFromGatewayAttributesToConnection(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: "probe"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	})
	var execConn string
	s.SetExecObserver(func(info toolapi.ExecInfo) { execConn = info.ConnID })
	var rejectConn *Connection
	s.SetToolACLObserver(func(ctx context.Context, _, _ string) { rejectConn = ConnectionFromContext(ctx) })

	conn := s.GatewayConnection(ClientIdentity{Key: "key:9"}, "")
	for i := 0; i < 2; i++ {
		if _, _, err := s.CallToolFromGateway(context.Background(), conn, "probe", nil); err != nil {
			t.Fatal(err)
		}
	}
	if got := conn.Info().ToolCalls; got != 2 {
		t.Errorf("tool calls = %d, want 2", got)
	}
	if execConn != conn.ID {
		t.Errorf("exec attributed to %q, want %q", execConn, conn.ID)
	}

	ctx := WithDefaultToolACL(context.Background(), []string{"other"})
	if _, _, err := s.CallToolFromGateway(ctx, conn, "probe", nil); err == nil {
		t.Fatal("tool outside the role ACL must be refused")
	}
	if rejectConn != conn {
		t.Error("an ACL rejection must be attributed to the gateway connection")
	}
}

func TestClientIdentityContext(t *testing.T) {
	if id := ClientIdentityFromContext(context.Background()); id != (ClientIdentity{}) {
		t.Errorf("unbound identity = %+v", id)
	}
	want := ClientIdentity{Key: "admin", Name: "admin token"}
	if id := ClientIdentityFromContext(WithClientIdentity(context.Background(), want)); id != want {
		t.Errorf("identity = %+v", id)
	}
}
