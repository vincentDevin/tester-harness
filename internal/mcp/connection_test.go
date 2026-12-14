package mcp

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/sandbox"

	"go.uber.org/zap"
)

func TestConnectionContextRoundTrip(t *testing.T) {
	if got := ConnectionFromContext(context.Background()); got != nil {
		t.Fatalf("expected nil connection on a bare context, got %v", got)
	}
	c := newConnection("c1", "s1", "sse", "1.2.3.4:5", time.Now())
	ctx := WithConnection(context.Background(), c)
	if got := ConnectionFromContext(ctx); got != c {
		t.Fatalf("ConnectionFromContext = %v, want the stored connection", got)
	}
}

func TestConnectionBindingAndScope(t *testing.T) {
	c := newConnection("c1", "", "stdio", "stdio", time.Now())

	// Unbound: no scope, zero attribution.
	if _, bound := c.ScopeIfBound(); bound {
		t.Fatal("fresh connection must be unbound")
	}
	if eng, _, _ := c.Snapshot(); eng != 0 {
		t.Fatalf("unbound snapshot engagement = %d, want 0", eng)
	}

	scope := sandbox.Scope{Hostnames: []string{"alpha.test"}}
	c.Bind(42, "tid-uuid", "alpha.test", scope)

	eng, tid, tgt := c.Snapshot()
	if eng != 42 || tid != "tid-uuid" || tgt != "alpha.test" {
		t.Fatalf("Snapshot() = (%d,%q,%q), want (42, tid-uuid, alpha.test)", eng, tid, tgt)
	}
	sc, bound := c.ScopeIfBound()
	if !bound {
		t.Fatal("bound connection must report bound=true")
	}
	if err := sc.Allow([]string{"alpha.test"}); err != nil {
		t.Fatalf("in-scope target should be allowed, got %v", err)
	}
	if err := sc.Allow([]string{"beta.test"}); err == nil {
		t.Fatal("out-of-scope target should be rejected by the connection's scope")
	}

	c.Unbind()
	if _, bound := c.ScopeIfBound(); bound {
		t.Fatal("Unbind() must drop the binding")
	}
}

func TestConnectionBumpToolCall(t *testing.T) {
	c := newConnection("c1", "", "http", "x", time.Now())
	c.BumpToolCall()
	c.BumpToolCall()
	if got := c.Info().ToolCalls; got != 2 {
		t.Fatalf("ToolCalls = %d, want 2", got)
	}
}

func TestServerRegistryLifecycle(t *testing.T) {
	s := NewServer(zap.NewNop())

	var disconnected string
	s.SetConnObserver(nil, func(c *Connection) { disconnected = c.ID })

	c := newConnection("c1", "s1", "sse", "1.2.3.4:5", time.Now())
	s.addConnection(c)

	if got := s.GetConnection("c1"); got != c {
		t.Fatalf("GetConnection = %v, want the registered connection", got)
	}
	if list := s.ListConnections(); len(list) != 1 || list[0].ID != "c1" {
		t.Fatalf("ListConnections = %v, want one entry c1", list)
	}

	s.removeConnection("c1")
	if got := s.GetConnection("c1"); got != nil {
		t.Fatal("connection should be gone after removeConnection")
	}
	if disconnected != "c1" {
		t.Fatalf("disconnect observer fired for %q, want c1", disconnected)
	}
}

func TestEmitExecResolvesConnectionBinding(t *testing.T) {
	s := NewServer(zap.NewNop())
	var got ExecInfo
	s.SetExecObserver(func(info ExecInfo) { got = info })

	c := newConnection("c1", "", "sse", "x", time.Now())
	c.Bind(7, "tid", "tgt", sandbox.Scope{})
	exec := &ToolExecution{ID: "e1", ToolName: "nmap", Status: "completed"}

	// audit B1: attribution is resolved from ctx's binder. WithConnection installs
	// the connection as that binder, so the inbound-MCP path carries its binding.
	s.emitExec(WithConnection(context.Background(), c), exec, execSourceMCPExternal, c, sandbox.RoERef{}, false)
	if got.Source != execSourceMCPExternal || got.ConnID != "c1" || got.EngagementID != 7 || got.TargetID != "tid" {
		t.Fatalf("ExecInfo = %+v, want source=mcp_external conn=c1 eng=7 target=tid", got)
	}

	// Agent path with no binder on ctx: no connection fields, no engagement.
	s.emitExec(context.Background(), exec, execSourceAgent, nil, sandbox.RoERef{}, false)
	if got.ConnID != "" || got.EngagementID != 0 {
		t.Fatalf("agent-path ExecInfo = %+v, want empty conn + engagement", got)
	}

	// Agent path WITH a binding (the v3 fan-out shape): attribution comes from
	// the run's own binder, which the process-global registry could not express.
	ab := sandbox.NewBinding()
	ab.Bind(11, "atid", "atgt", sandbox.Scope{})
	s.emitExec(sandbox.WithBinder(context.Background(), ab), exec, execSourceAgent, nil, sandbox.RoERef{}, false)
	if got.ConnID != "" || got.EngagementID != 11 || got.TargetID != "atid" {
		t.Fatalf("bound agent-path ExecInfo = %+v, want conn=\"\" eng=11 target=atid", got)
	}
}

func TestConnectionPlanned(t *testing.T) {
	c := newConnection("c1", "", "stdio", "stdio", time.Now())
	var _ sandbox.ScopeBinder = c
	c.SetPlanned(true)
	if c.Planned() {
		t.Error("an unbound connection reports a planned engagement")
	}
	sandbox.BindTo(c, 7, "tid", "app.example.com", sandbox.EngagementState{Planned: true})
	if !c.Planned() || !sandbox.PlannedFromContext(WithConnection(context.Background(), c)) {
		t.Error("a planned engagement is not planned on the connection")
	}
	c.Unbind()
	if c.Planned() {
		t.Error("Unbind left the connection planned")
	}
}

func TestRebindEngagement(t *testing.T) {
	s := NewServer(zap.NewNop())
	a := newConnection("a", "", "stdio", "stdio", time.Now())
	b := newConnection("b", "", "stdio", "stdio", time.Now())
	other := newConnection("o", "", "stdio", "stdio", time.Now())
	for _, c := range []*Connection{a, b, other} {
		s.addConnection(c)
	}
	sandbox.BindTo(a, 7, "tid", "app.example.com", sandbox.EngagementState{Scope: sandbox.Scope{Hostnames: []string{"draft.example.com"}}, Planned: true})
	sandbox.BindTo(b, 7, "tid", "app.example.com", sandbox.EngagementState{Planned: true})
	sandbox.BindTo(other, 8, "tid2", "other.example.com", sandbox.EngagementState{Planned: true})

	signed := sandbox.Scope{Hostnames: []string{"app.example.com"}}
	v2 := sandbox.RoERef{RoEID: 3, SignoffID: 9}
	if n := s.RebindEngagement(7, sandbox.EngagementState{Scope: signed, RoE: v2}); n != 2 {
		t.Fatalf("rebound %d sessions, want 2", n)
	}
	for _, c := range []*Connection{a, b} {
		sc, _ := c.ScopeIfBound()
		if c.Planned() || len(sc.Hostnames) != 1 || sc.Hostnames[0] != "app.example.com" {
			t.Errorf("session %s: planned=%v scope=%+v", c.ID, c.Planned(), sc)
		}
		if c.RoE() != v2 {
			t.Errorf("session %s RoE = %+v, want %+v", c.ID, c.RoE(), v2)
		}
		if pin, _, _ := c.Pin(); pin != "tid" {
			t.Errorf("session %s lost its target pin: %q", c.ID, pin)
		}
	}
	if !other.Planned() || other.RoE() != (sandbox.RoERef{}) {
		t.Error("another engagement's session was rebound")
	}
	if n := s.RebindEngagement(7, sandbox.EngagementState{Scope: signed, Held: true, HoldReason: "pause", RoE: v2}); n != 2 {
		t.Fatalf("rebound %d sessions for a hold, want 2", n)
	}
	if held, why := a.Hold(); !held || why != "pause" {
		t.Errorf("held session = %v %q", held, why)
	}
	a.Unbind()
	if held, _ := a.Hold(); a.RoE() != (sandbox.RoERef{}) || held {
		t.Error("Unbind kept the RoE or the hold")
	}
	sandbox.BindTo(b, 7, "tid", "app.example.com", sandbox.EngagementState{})
	if n := s.UnbindEngagement(7); n != 1 {
		t.Errorf("unbound %d sessions, want 1 (a was already unbound)", n)
	}
	if id, _, _ := b.Snapshot(); id != 0 {
		t.Error("UnbindEngagement left a session bound")
	}
	if id, _, _ := other.Snapshot(); id != 8 {
		t.Error("UnbindEngagement unbound another engagement's session")
	}
	if s.UnbindEngagement(0) != 0 {
		t.Error("engagement 0 matched unbound sessions")
	}
	if s.RebindEngagement(0, sandbox.EngagementState{Scope: signed, RoE: v2}) != 0 {
		t.Error("engagement 0 matched unbound sessions")
	}
}
