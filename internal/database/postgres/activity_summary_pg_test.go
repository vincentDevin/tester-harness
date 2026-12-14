package postgres

import (
	"context"
	"testing"
	"time"
)

// TestActivitySummaryAndCountByType pins the dashboard aggregates: lossless
// cost summing from payload cents, terminal-only tool-call counting, the
// failed-call split, and CountByType. All events are inserted
// "now" so the today-window holds in any timezone; the *time.Location
// parameter is exercised with an explicit non-UTC zone.
func TestActivitySummaryAndCountByType(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	// Status vocabulary is the executor's: terminal = completed|failed
	// (a 'running' row must not count); findings ride the
	// vulnerability_recorded event type.
	now := time.Now()
	ins := []ActivityEventInsert{
		{EventID: "s1", EventType: "tool_call", Source: "agent", ToolName: "nmap", Status: "completed", CreatedAt: now},
		{EventID: "s2", EventType: "tool_call", Source: "agent", ToolName: "sqlmap", Status: "failed", CreatedAt: now},
		{EventID: "s3", EventType: "tool_call", Source: "agent", ToolName: "ffuf", Status: "running", CreatedAt: now}, // non-terminal: not counted
		{EventID: "s4", EventType: "llm_call", Source: "agent", Status: "completed",
			Payload: map[string]any{"cost_cents": 12, "total_tokens": 345}, CreatedAt: now},
		{EventID: "s5", EventType: "llm_call", Source: "agent", Status: "completed",
			Payload: map[string]any{"cost_cents": 30, "total_tokens": 1000}, CreatedAt: now},
		{EventID: "s6", EventType: "vulnerability_recorded", Source: "agent", Severity: "HIGH", CreatedAt: now},
	}
	if err := store.InsertBatch(ctx, ins); err != nil {
		t.Fatalf("seed: %v", err)
	}

	loc, err := time.LoadLocation("America/Chicago")
	if err != nil {
		t.Fatalf("load location: %v", err)
	}
	sum, err := store.Summary(ctx, loc)
	if err != nil {
		t.Fatalf("Summary = %v, want nil", err)
	}

	if sum.ToolCallsToday != 2 {
		t.Errorf("ToolCallsToday = %d, want 2 (terminal statuses only; 'running' excluded)", sum.ToolCallsToday)
	}
	if sum.ToolCallsFailedToday != 1 {
		t.Errorf("ToolCallsFailedToday = %d, want 1", sum.ToolCallsFailedToday)
	}
	if sum.LLMCallsToday != 2 {
		t.Errorf("LLMCallsToday = %d, want 2", sum.LLMCallsToday)
	}
	if sum.TokenSpendCentsToday != 42 {
		t.Errorf("TokenSpendCentsToday = %d, want 42 (lossless SUM of payload cents)", sum.TokenSpendCentsToday)
	}
	if sum.TotalTokensToday != 1345 {
		t.Errorf("TotalTokensToday = %d, want 1345", sum.TotalTokensToday)
	}
	if sum.FindingsToday != 1 {
		t.Errorf("FindingsToday = %d, want 1", sum.FindingsToday)
	}
	if sum.SuccessRatePct != 50 {
		t.Errorf("SuccessRatePct = %v, want 50 (1 completed of 2 terminal)", sum.SuccessRatePct)
	}
	if len(sum.ToolCallsSeries) != 30 || len(sum.TokenSpendSeries) != 24 {
		t.Errorf("series lengths = (%d, %d), want (30, 24)", len(sum.ToolCallsSeries), len(sum.TokenSpendSeries))
	}

	counts, err := store.CountByType(ctx)
	if err != nil {
		t.Fatalf("CountByType = %v, want nil", err)
	}
	if counts["tool_call"] != 3 || counts["llm_call"] != 2 || counts["vulnerability_recorded"] != 1 {
		t.Errorf("CountByType = %v, want tool_call:3 llm_call:2 vulnerability_recorded:1", counts)
	}
}
