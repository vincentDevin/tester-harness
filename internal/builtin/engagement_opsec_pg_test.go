package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

func TestEngagementOpsecTools(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	bus := &captureBus{}
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, bus, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())

	call := func(name string, args map[string]any) (string, bool) {
		t.Helper()
		res, _, err := srv.CallTool(ctx, name, args)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return res.Content[0].Text, res.IsError
	}

	if text, isErr := call(mcp.ToolStartEngagement, map[string]any{"name": "loud", "target": "loud.example.com", "opsec": "deafening"}); !isErr || !strings.Contains(text, "Unknown opsec posture") {
		t.Fatalf("unknown posture on start: %v %s", isErr, text)
	}
	text, isErr := call(mcp.ToolStartEngagement, map[string]any{"name": "quiet", "target": "quiet.example.com", "opsec": "stealth"})
	if isErr {
		t.Fatal(text)
	}
	var started map[string]any
	mustJSONInto(t, text, &started)
	if started["opsec"] != "stealth" {
		t.Fatalf("started opsec = %v", started["opsec"])
	}
	id := int64(started["id"].(float64))

	text, isErr = call(mcp.ToolSetEngagementOpsec, map[string]any{"engagement_id": id, "posture": "Paranoid"})
	if isErr || !strings.Contains(text, "stealth → paranoid") {
		t.Fatalf("set: %v %s", isErr, text)
	}
	if got, _, _ := pgdb.NewEngagements(pool).OpsecFor(ctx, id); got != "paranoid" {
		t.Errorf("stored posture = %q", got)
	}
	changes := postureChanges(bus)
	if len(changes) != 1 {
		t.Fatalf("posture-change events = %d, want 1", len(changes))
	}
	ev := changes[0]
	if ev.Type != events.TypeOpsecPostureChanged || ev.EngagementID != id || ev.Payload["from"] != "stealth" || ev.Payload["to"] != "paranoid" {
		t.Errorf("event = %+v", ev)
	}

	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"engagement_id": id, "posture": "loud"}, "Unknown opsec posture"},
		{map[string]any{"engagement_id": 0, "posture": "normal"}, "positive integer"},
		{map[string]any{"engagement_id": 999999, "posture": "normal"}, "Failed to set"},
	} {
		if text, isErr := call(mcp.ToolSetEngagementOpsec, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("args %v: %v %s, want error containing %q", tc.args, isErr, text, tc.want)
		}
	}
	if n := len(postureChanges(bus)); n != 1 {
		t.Errorf("failed changes must not emit events; have %d", n)
	}
}

func postureChanges(b *captureBus) []events.ActivityEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []events.ActivityEvent
	for _, ev := range b.events {
		if ev.Type == events.TypeOpsecPostureChanged {
			out = append(out, ev)
		}
	}
	return out
}
