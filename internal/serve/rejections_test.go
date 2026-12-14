package serve

import (
	"context"
	"sync"
	"testing"

	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

type recBus struct {
	mu  sync.Mutex
	evs []events.ActivityEvent
}

func (b *recBus) Publish(ev events.ActivityEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evs = append(b.evs, ev)
}
func (b *recBus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return make(chan events.ActivityEvent), func() {}
}
func (b *recBus) Recent(events.Filter) []events.ActivityEvent { return nil }

func TestScopeViolationObserverPublishes(t *testing.T) {
	bus := &recBus{}
	obs := scopeViolationObserver(bus)

	b := sandbox.NewBinding()
	b.Bind(12, "tid-1", "app.example.com", sandbox.Scope{CIDRs: []string{"198.51.100.0/24"}})
	ctx := sandbox.WithBinder(context.Background(), b)
	conn := &mcp.Connection{ID: "conn-1", Transport: "streamable-http"}
	conn.Bind(12, "tid-1", "app.example.com", sandbox.Scope{})
	wire := mcp.WithConnection(context.Background(), conn)

	obs(wire, "nmap", sandbox.RuleOutOfScope, []string{"-p", "80", "203.0.113.5"}, "target 203.0.113.5 is out-of-scope")
	obs(ctx, "exec", "unsafe_shell", []string{"curl http://$(hostname)/"}, "command substitution")

	if len(bus.evs) != 2 {
		t.Fatalf("events = %d, want 2", len(bus.evs))
	}
	ev := bus.evs[0]
	if ev.Type != events.TypeScopeViolation || ev.Source != events.SourceMCPExternal || ev.ConnID != conn.ID ||
		ev.ToolName != "nmap" || ev.EngagementID != 12 || ev.TargetID != "tid-1" || ev.Severity != "high" ||
		ev.Payload["rule"] != sandbox.RuleOutOfScope || ev.Payload["target"] != "app.example.com" {
		t.Errorf("wire event = %+v", ev)
	}
	if agent := bus.evs[1]; agent.Source != events.SourceAgent || agent.ConnID != "" || agent.Payload["rule"] != "unsafe_shell" {
		t.Errorf("agent event = %+v", agent)
	}

	scopeViolationObserver(nil)(ctx, "nmap", "out_of_scope", nil, "")
}

func TestRefusalObserversPublishToTheSecurityFeed(t *testing.T) {
	bus := &recBus{}
	conn := &mcp.Connection{ID: "conn-7", Transport: "streamable-http"}
	conn.Bind(4, "tid-a", "a.example.com", sandbox.Scope{})
	conn.Unbind() // finished, still pinned
	ctx := mcp.WithConnection(context.Background(), conn)

	toolACLObserver(bus)(ctx, "nmap", "tool not in this connection's role allow-list")
	targetPinObserver(bus)(ctx, "get_engagement", "engagement 9 belongs to a different target")

	if len(bus.evs) != 2 {
		t.Fatalf("events = %d, want 2", len(bus.evs))
	}
	if acl := bus.evs[0]; acl.Type != events.TypeToolACLViolation || acl.ToolName != "nmap" || acl.ConnID != "conn-7" || acl.Severity != "medium" {
		t.Errorf("ACL event = %+v", acl)
	}
	pin := bus.evs[1]
	if pin.Type != events.TypeScopeViolation || pin.Payload["rule"] != "target_pin" || pin.Payload["pinned_target"] != "a.example.com" ||
		pin.EngagementID != 4 || pin.TargetID != "tid-a" || pin.Severity != "high" {
		t.Errorf("pin event = %+v (a finished session is attributed to its pinned engagement)", pin)
	}
	toolACLObserver(nil)(ctx, "nmap", "")
	targetPinObserver(nil)(ctx, "x", "")
}

func TestPublishNewDenialsOncePerDestination(t *testing.T) {
	bus := &recBus{}
	seen := map[int64]map[string]bool{}
	publishNewDenials(bus, seen, 7, []string{"8.8.4.4", "169.254.169.254"})
	publishNewDenials(bus, seen, 7, []string{"8.8.4.4", "192.168.65.254"})
	if len(bus.evs) != 3 {
		t.Fatalf("events = %d, want one per new destination (3)", len(bus.evs))
	}
	ev := bus.evs[2]
	if ev.Type != events.TypeScopeViolation || ev.EngagementID != 7 || ev.Payload["rule"] != "egress_denied" || ev.Payload["destination"] != "192.168.65.254" {
		t.Errorf("event = %+v", ev)
	}
}
