package postgres

import (
	"context"
	"testing"
	"time"
)

// TestActivityInsertBatchAndListFilters pins the audit-named dynamic filter
// builder (buildWhere) through real SQL: every filter dimension, the
// malformed-TargetID -> match-NOTHING guard (the export-scoping guarantee —
// it must never silently widen to the whole table), and Insert/InsertBatch
// writing identical rows.
func TestActivityInsertBatchAndListFilters(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	targets := NewTargets(pool)
	ctx := context.Background()

	target, err := targets.Create(ctx, CreateTargetInput{Name: "t", Kind: "host", PrimaryIdentifier: "t.example"})
	if err != nil {
		t.Fatalf("seed target: %v", err)
	}

	base := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := store.Insert(ctx, ActivityEventInsert{
		EventID: "ev-1", EventType: "tool_call", Source: "agent",
		ToolName: "nmap", Status: "success", EngagementID: 0,
		Payload: map[string]any{"needle": "xyzzy-payload-only"}, CreatedAt: base,
	}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	batch := []ActivityEventInsert{
		{EventID: "ev-2", EventType: "tool_call", Source: "mcp_external", ConnID: "conn-a",
			ToolName: "sqlmap", Status: "failed", CreatedAt: base.Add(10 * time.Minute)},
		{EventID: "ev-3", EventType: "scope_violation", Source: "mcp_external", ConnID: "conn-a",
			ToolName: "nmap", TargetID: target.ID.String(), CreatedAt: base.Add(20 * time.Minute)},
		{EventID: "ev-4", EventType: "llm_call", Source: "agent",
			Title: "completion", CreatedAt: base.Add(30 * time.Minute)},
	}
	if err := store.InsertBatch(ctx, batch); err != nil {
		t.Fatalf("InsertBatch: %v", err)
	}

	if n, err := store.CountRows(ctx); err != nil || n != 4 {
		t.Fatalf("CountRows = (%d, %v), want 4", n, err)
	}

	tests := []struct {
		name    string
		filter  ActivityFilter
		wantIDs []string
	}{
		{"no filter returns all (newest first)", ActivityFilter{}, []string{"ev-4", "ev-3", "ev-2", "ev-1"}},
		{"by type", ActivityFilter{Type: "scope_violation"}, []string{"ev-3"}},
		{"by source", ActivityFilter{Source: "agent"}, []string{"ev-4", "ev-1"}},
		{"by conn id", ActivityFilter{ConnID: "conn-a"}, []string{"ev-3", "ev-2"}},
		{"by valid target id", ActivityFilter{TargetID: target.ID.String()}, []string{"ev-3"}},
		{"malformed target id matches NOTHING", ActivityFilter{TargetID: "not-a-uuid"}, nil},
		{"since/until window", ActivityFilter{Since: base.Add(5 * time.Minute), Until: base.Add(25 * time.Minute)}, []string{"ev-3", "ev-2"}},
		{"query matches payload text", ActivityFilter{Query: "xyzzy"}, []string{"ev-1"}},
		{"query matches tool name", ActivityFilter{Query: "sqlmap"}, []string{"ev-2"}},
		{"multi-filter AND", ActivityFilter{Source: "mcp_external", Type: "tool_call"}, []string{"ev-2"}},
		{"limit caps rows", ActivityFilter{Limit: 2}, []string{"ev-4", "ev-3"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows, err := store.List(ctx, tt.filter)
			if err != nil {
				t.Fatalf("List = %v, want nil", err)
			}
			var got []string
			for _, r := range rows {
				got = append(got, r.ID)
			}
			if len(got) != len(tt.wantIDs) {
				t.Fatalf("ids = %v, want %v", got, tt.wantIDs)
			}
			for i := range got {
				if got[i] != tt.wantIDs[i] {
					t.Fatalf("ids = %v, want %v", got, tt.wantIDs)
				}
			}
		})
	}

	// Round-trip fidelity of one full row through List.
	rows, err := store.List(ctx, ActivityFilter{Type: "scope_violation"})
	if err != nil || len(rows) != 1 {
		t.Fatalf("List(scope_violation) = (%v, %v)", rows, err)
	}
	ev3 := rows[0]
	if ev3.Source != "mcp_external" || ev3.ConnID != "conn-a" || ev3.ToolName != "nmap" || ev3.TargetID != target.ID.String() {
		t.Errorf("row = %+v, want the inserted ev-3 fields back", ev3)
	}
}

// TestActivityPrune pins the two retention primitives the Phase-D pruner
// drives: age-based and row-cap-based chunked deletes.
func TestActivityPrune(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewActivityEvents(pool)
	ctx := context.Background()

	now := time.Now()
	var ins []ActivityEventInsert
	for i, age := range []time.Duration{72 * time.Hour, 48 * time.Hour, 2 * time.Hour, time.Hour} {
		ins = append(ins, ActivityEventInsert{
			EventID:   "ev-" + string(rune('a'+i)),
			EventType: "tool_call", Source: "agent",
			CreatedAt: now.Add(-age),
		})
	}
	if err := store.InsertBatch(ctx, ins); err != nil {
		t.Fatalf("seed: %v", err)
	}

	deleted, err := store.PruneOlderThan(ctx, now.Add(-24*time.Hour), 10, 0)
	if err != nil {
		t.Fatalf("PruneOlderThan = %v, want nil", err)
	}
	if deleted != 2 {
		t.Errorf("PruneOlderThan deleted %d, want 2 (the 72h and 48h rows)", deleted)
	}

	deleted, err = store.PruneToMaxRows(ctx, 1, 10, 0)
	if err != nil {
		t.Fatalf("PruneToMaxRows = %v, want nil", err)
	}
	if deleted != 1 {
		t.Errorf("PruneToMaxRows deleted %d, want 1 (keep the newest)", deleted)
	}
	rows, err := store.List(ctx, ActivityFilter{})
	if err != nil || len(rows) != 1 || rows[0].ID != "ev-d" {
		t.Errorf("survivor = %v (%v), want only the newest row ev-d", rows, err)
	}
}
