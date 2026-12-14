package postgres

import (
	"context"
	"testing"
)

func TestToolCallCounts(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewActivityEvents(pool)
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))

	active := mkEngagement(t, pool, "counts-active")
	other := mkEngagement(t, pool, "counts-other")
	done := mkEngagement(t, pool, "counts-done")
	if _, err := engagements.Finish(ctx, done, "complete", nil); err != nil {
		t.Fatal(err)
	}

	ins := []ActivityEventInsert{
		// one call = start + end events under one id
		{EventID: "x1", EventType: "tool_call", Source: "agent", EngagementID: active, ToolName: "nmap", Status: "running"},
		{EventID: "x1", EventType: "tool_call", Source: "agent", EngagementID: active, ToolName: "nmap", Status: "completed"},
		{EventID: "x2", EventType: "tool_call", Source: "agent", EngagementID: active, ToolName: "nuclei", Status: "running"},
		// control-plane tool: excluded
		{EventID: "x3", EventType: "tool_call", Source: "agent", EngagementID: active, ToolName: "start_engagement"},
		// other event types: excluded
		{EventID: "x4", EventType: "discovery_host", Source: "system", EngagementID: active},
		{EventID: "y1", EventType: "tool_call", Source: "agent", EngagementID: other, ToolName: "subfinder"},
		// finished engagement: excluded
		{EventID: "z1", EventType: "tool_call", Source: "agent", EngagementID: done, ToolName: "nmap"},
		// unbound call: excluded
		{EventID: "u1", EventType: "tool_call", Source: "agent", ToolName: "nmap"},
	}
	if err := store.InsertBatch(ctx, ins); err != nil {
		t.Fatal(err)
	}

	counts, err := store.ToolCallCounts(ctx, []string{"start_engagement"})
	if err != nil {
		t.Fatal(err)
	}
	if counts[active] != 2 || counts[other] != 1 {
		t.Errorf("counts = %v, want active=2 other=1", counts)
	}
	if _, ok := counts[done]; ok {
		t.Error("finished engagements must not be loaded")
	}
	if all, err := store.ToolCallCounts(ctx, nil); err != nil || all[active] != 3 {
		t.Errorf("with no exclusions active = %d (%v), want 3", all[active], err)
	}
	var nilStore *ActivityEvents
	if _, err := nilStore.ToolCallCounts(ctx, nil); err == nil {
		t.Error("nil store must error")
	}
}
