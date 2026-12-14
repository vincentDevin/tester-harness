package postgres

import (
	"testing"
	"time"

	"tester-harness/internal/events"
)

func TestActivityInsertOf(t *testing.T) {
	t.Parallel()
	ts := time.Date(2021, 5, 6, 7, 8, 9, 0, time.UTC)
	in := ActivityInsertOf(events.ActivityEvent{
		ID: "evt-1", Type: "tool_call", Source: "agent", ConnID: "c1",
		EngagementID: 7, TargetID: "tgt", ToolName: "nmap", Status: "completed",
		Title: "scan", Severity: "info", DurationMS: 120, Payload: map[string]any{"k": "v"}, CreatedAt: ts,
	})
	if in.EventID != "evt-1" || in.EventType != "tool_call" || in.ToolName != "nmap" || in.ConnID != "c1" ||
		in.EngagementID != 7 || in.Status != "completed" || in.DurationMS != 120 || !in.CreatedAt.Equal(ts) {
		t.Errorf("mapped fields wrong: %+v", in)
	}
	if in := ActivityInsertOf(events.ActivityEvent{ID: "x"}); in.CreatedAt.IsZero() {
		t.Error("a zero CreatedAt should default to now")
	}
}
