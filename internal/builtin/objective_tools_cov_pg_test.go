package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
)

func TestObjectiveToolsWithoutPostgres(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerObjectiveTools(srv, nil, nil, zap.NewNop())
	for _, tool := range []string{mcp.ToolAddObjective, mcp.ToolGetObjective, mcp.ToolListObjectives, mcp.ToolUpdateObjective} {
		text, isErr := covACall(t, srv, context.Background(), tool, map[string]any{})
		if !isErr || !strings.Contains(text, "Postgres") {
			t.Errorf("%s without a store = %v %q", tool, isErr, text)
		}
	}
}

func TestObjectiveToolsFilteringAndEvents(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	bus := &covABus{}
	srv := mcp.NewServer(zap.NewNop())
	registerObjectiveTools(srv, pool, bus, zap.NewNop())
	ctx := context.Background()
	_, eng := covABound(t, pool, "opplan", "plan.example.com", `{}`)

	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"phase": "recon"}, "title is required"},
		{map[string]any{"title": "map ports"}, "phase is required"},
	} {
		if text, isErr := covACall(t, srv, ctx, mcp.ToolAddObjective, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("add %v = %v %q, want %q", tc.args, isErr, text, tc.want)
		}
	}

	first := covAOK(t, srv, ctx, mcp.ToolAddObjective, map[string]any{
		"title": "map ports", "phase": "recon", "engagement_id": float64(eng.ID), "notes": "start broad",
	})
	firstID := first["id"].(float64)
	second := covAOK(t, srv, ctx, mcp.ToolAddObjective, map[string]any{
		"title": "exploit login", "phase": "exploit", "engagement_id": eng.ID,
		"depends_on": []any{firstID, "not-a-number", "7"}, "notes": "after recon",
	})
	covAOK(t, srv, ctx, mcp.ToolAddObjective, map[string]any{"title": "unattached", "phase": "recon"})

	if evs := bus.ofType(events.TypeObjectiveAdded); len(evs) != 3 || evs[0].EngagementID != eng.ID || evs[2].EngagementID != 0 || evs[0].Payload["phase"] != "recon" {
		t.Errorf("objective_added events = %+v", evs)
	}

	got := covAOK(t, srv, ctx, mcp.ToolGetObjective, map[string]any{"id": second["id"]})
	if deps, _ := got["depends_on"].([]any); len(deps) != 2 || got["engagement_id"] != float64(eng.ID) {
		t.Errorf("get = %v, want two numeric dependencies and the engagement", got)
	}
	if text, isErr := covACall(t, srv, ctx, mcp.ToolGetObjective, map[string]any{}); !isErr || !strings.Contains(text, "Missing or invalid") {
		t.Errorf("get without id = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, ctx, mcp.ToolGetObjective, map[string]any{"id": 987654}); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("get unknown = %v %q", isErr, text)
	}

	count := func(filter map[string]any) int {
		t.Helper()
		return int(covAOK(t, srv, ctx, mcp.ToolListObjectives, filter)["count"].(float64))
	}
	if n := count(nil); n != 3 {
		t.Errorf("unfiltered count = %d, want 3", n)
	}
	if n := count(map[string]any{"phase": "recon"}); n != 2 {
		t.Errorf("recon count = %d, want 2", n)
	}
	if n := count(map[string]any{"engagement_id": eng.ID}); n != 2 {
		t.Errorf("engagement count = %d, want 2", n)
	}
	if n := count(map[string]any{"status": "complete"}); n != 0 {
		t.Errorf("complete count = %d, want 0", n)
	}

	upd := covAOK(t, srv, ctx, mcp.ToolUpdateObjective, map[string]any{"id": firstID, "status": "complete", "notes": "done"})
	if upd["status"] != "complete" || upd["notes"] != "done" {
		t.Errorf("update = %v", upd)
	}
	upd = covAOK(t, srv, ctx, mcp.ToolUpdateObjective, map[string]any{"id": firstID, "status": "ruled_out"})
	if upd["notes"] != "done" {
		t.Errorf("omitted notes must be left unchanged, got %v", upd["notes"])
	}
	if evs := bus.ofType(events.TypeObjectiveUpdated); len(evs) != 2 || evs[1].Payload["new_status"] != "ruled_out" || evs[0].EngagementID != eng.ID {
		t.Errorf("objective_updated events = %+v", evs)
	}
	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{"status": "complete"}, "Missing or invalid"},
		{map[string]any{"id": firstID, "status": "  "}, "Missing `status`"},
		{map[string]any{"id": firstID, "status": "bogus"}, "invalid status"},
		{map[string]any{"id": 987654, "status": "complete"}, "not found"},
	} {
		if text, isErr := covACall(t, srv, ctx, mcp.ToolUpdateObjective, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("update %v = %v %q, want %q", tc.args, isErr, text, tc.want)
		}
	}
}

func TestObjectiveToolsStoreFailure(t *testing.T) {
	t.Parallel()
	pool, err := pgdb.New(context.Background(), covADSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	srv := mcp.NewServer(zap.NewNop())
	registerObjectiveTools(srv, pool, nil, zap.NewNop())
	ctx := context.Background()
	for tool, args := range map[string]map[string]any{
		mcp.ToolAddObjective:    {"title": "t", "phase": "recon"},
		mcp.ToolListObjectives:  {},
		mcp.ToolUpdateObjective: {"id": 1, "status": "complete"},
	} {
		if _, isErr := covACall(t, srv, ctx, tool, args); !isErr {
			t.Errorf("%s against a closed pool must fail", tool)
		}
	}
}

func TestObjectiveHelpers(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   any
		want int64
		ok   bool
	}{
		{int64(5), 5, true}, {7, 7, true}, {int32(9), 9, true}, {float64(3), 3, true}, {" 12", 0, false}, {"12", 12, true}, {"x", 0, false}, {true, 0, false}, {nil, 0, false},
	} {
		if got, ok := toInt64(tc.in); got != tc.want || ok != tc.ok {
			t.Errorf("toInt64(%#v) = %d, %v; want %d, %v", tc.in, got, ok, tc.want, tc.ok)
		}
	}
	res := jsonResult(make(chan int))
	if !res.IsError || !strings.Contains(res.Content[0].Text, "marshal result") {
		t.Errorf("unmarshalable result = %+v", res)
	}
	if res := jsonResult(map[string]int{"a": 1}); res.IsError || !strings.Contains(res.Content[0].Text, `"a": 1`) {
		t.Errorf("jsonResult = %+v", res)
	}
}
