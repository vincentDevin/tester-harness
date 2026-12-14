package mcp

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

func gatedServer(t *testing.T) (*Server, *[]int64) {
	t.Helper()
	var seen []int64
	s := NewServer(zap.NewNop())
	ok := func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	}
	s.RegisterTool(toolapi.Tool{Name: "probe"}, ok)
	s.RegisterTool(toolapi.Tool{Name: BuiltinToolNames()[0]}, ok)
	s.SetPaceGate(func(_ context.Context, engagementID int64, _ string) error {
		seen = append(seen, engagementID)
		return nil
	})
	return s, &seen
}

func boundCtx(t *testing.T, id int64) context.Context {
	t.Helper()
	ctx, err := sandbox.BindEngagement(context.Background(), id, "", "app.example.com", nil, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	return ctx
}

func TestPaceGateSeesEngagementOnEveryPath(t *testing.T) {
	boundConn := newConnection("c1", "s1", "http", "", time.Now())
	boundConn.Bind(5, "", "app.example.com", sandbox.Scope{})
	unboundConn := newConnection("c2", "s2", "http", "", time.Now())

	cases := []struct {
		name string
		call func(s *Server) error
		want int64
	}{
		{"agent path, unbound", func(s *Server) error {
			_, _, err := s.CallTool(context.Background(), "probe", nil)
			return err
		}, 0},
		{"agent path, engagement on ctx", func(s *Server) error {
			_, _, err := s.CallTool(boundCtx(t, 7), "probe", nil)
			return err
		}, 7},
		{"gateway path, engagement on ctx", func(s *Server) error {
			_, _, err := s.CallToolFromGateway(boundCtx(t, 8), nil, "probe", nil)
			return err
		}, 8},
		{"wire path, connection binding wins", func(s *Server) error {
			_, _, err := s.executeTool(WithConnection(boundCtx(t, 9), boundConn), "probe", nil, execSourceMCPExternal, boundConn)
			return err
		}, 5},
		{"wire path, unbound connection falls back to ctx", func(s *Server) error {
			_, _, err := s.executeTool(boundCtx(t, 9), "probe", nil, execSourceMCPExternal, unboundConn)
			return err
		}, 9},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, seen := gatedServer(t)
			if err := tc.call(s); err != nil {
				t.Fatal(err)
			}
			if len(*seen) != 1 || (*seen)[0] != tc.want {
				t.Fatalf("gate saw %v, want [%d]", *seen, tc.want)
			}
		})
	}
}

func TestPaceGateSkipsControlPlaneTools(t *testing.T) {
	s, seen := gatedServer(t)
	if _, _, err := s.CallTool(boundCtx(t, 7), BuiltinToolNames()[0], nil); err != nil {
		t.Fatal(err)
	}
	if len(*seen) != 0 {
		t.Fatalf("control-plane tool must not be gated, gate saw %v", *seen)
	}
}

type decoratedKey struct{}

func TestCallContextSeesEngagementAndReachesHandler(t *testing.T) {
	s := NewServer(zap.NewNop())
	var handlerSaw []int64
	s.RegisterTool(toolapi.Tool{Name: "probe"}, func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		v, _ := ctx.Value(decoratedKey{}).(int64)
		handlerSaw = append(handlerSaw, v)
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	})
	control := BuiltinToolNames()[0]
	s.RegisterTool(toolapi.Tool{Name: control}, func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
		if ctx.Value(decoratedKey{}) != nil {
			t.Error("control-plane tools must not be decorated")
		}
		return &toolapi.ToolResult{}, nil
	})
	var gateSaw int64 = -1
	s.SetCallContext(func(ctx context.Context, engagementID int64) context.Context {
		return context.WithValue(ctx, decoratedKey{}, engagementID+100)
	})
	s.SetPaceGate(func(ctx context.Context, _ int64, _ string) error {
		gateSaw, _ = ctx.Value(decoratedKey{}).(int64)
		return nil
	})

	conn := newConnection("c", "s", "stdio", "", time.Now())
	conn.Bind(4, "", "app.example.com", sandbox.Scope{})
	if _, _, err := s.CallTool(boundCtx(t, 7), "probe", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.executeTool(WithConnection(context.Background(), conn), "probe", nil, execSourceMCPExternal, conn); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CallToolFromGateway(boundCtx(t, 8), nil, "probe", nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CallTool(boundCtx(t, 9), control, nil); err != nil {
		t.Fatal(err)
	}
	if want := []int64{107, 104, 108}; len(handlerSaw) != 3 || handlerSaw[0] != want[0] || handlerSaw[1] != want[1] || handlerSaw[2] != want[2] {
		t.Fatalf("handler saw %v, want %v (agent, wire/stdio, gateway)", handlerSaw, want)
	}
	if gateSaw != 108 {
		t.Errorf("the pace gate must see the decorated context, saw %d", gateSaw)
	}
}
