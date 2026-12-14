package mcp

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/toolapi"
)

func TestConnectionsCarryTheirClientKey(t *testing.T) {
	s := NewServer(zap.NewNop())
	gw := s.GatewayConnection(ClientIdentity{Key: "key:k1", Name: "agent-a"}, "10.0.0.5:1")
	if info := gw.Info(); info.ClientKey != "key:k1" || info.ClientKeyName != "agent-a" {
		t.Errorf("gateway connection = %+v", info)
	}
	if anon := s.GatewayConnection(ClientIdentity{}, "10.0.0.6:1"); anon.ClientKey().Key != "anonymous" {
		t.Errorf("anonymous gateway key = %+v", anon.ClientKey())
	}
	if _, live := s.SessionClientKey("no-such-session"); live {
		t.Error("an unknown session reported live")
	}
}

func TestExecutionsNameTheirSessionAndKey(t *testing.T) {
	s := NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: ToolGetEngagement}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{}, nil
	})
	var seen []toolapi.ToolExecution
	s.SetExecObserver(func(info toolapi.ExecInfo) { seen = append(seen, *info.Exec) })
	conn := newConnection("conn-1", "sid-1", transportStreamableHTTP, "10.0.0.5:1", time.Now())
	conn.SetClientKey(ClientIdentity{Key: "key:k1", Name: "agent-a"})
	if _, _, err := s.executeTool(WithConnection(context.Background(), conn), ToolGetEngagement, nil, execSourceMCPExternal, conn); err != nil {
		t.Fatal(err)
	}
	if len(seen) == 0 || seen[0].ConnID != "conn-1" || seen[0].APIKeyID != "k1" {
		t.Fatalf("executions = %+v", seen)
	}
	if got := APIKeyIDFromContext(WithConnection(context.Background(), conn)); got != "k1" {
		t.Errorf("APIKeyIDFromContext = %q", got)
	}
	admin := newConnection("conn-2", "", transportStreamableHTTP, "", time.Now())
	admin.SetClientKey(ClientIdentity{Key: "admin"})
	if admin.APIKeyID() != "" || APIKeyIDFromContext(context.Background()) != "" {
		t.Error("the admin token or no session named a client key")
	}
}
