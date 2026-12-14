package postgres

import (
	"context"
	"testing"
	"time"

	"tester-harness/internal/toolapi"
)

// TestToolExecutionFilterCombos pins the audit-named buildToolExecQuery
// builder through real SQL: status equality, case-insensitive partial
// tool_name ILIKE, both together, pagination, and the
// CountToolExecutions/Load lockstep.
func TestToolExecutionFilterCombos(t *testing.T) {
	t.Parallel()
	store := NewToolExecutions(newTestPool(t))
	ctx := context.Background()

	start := time.Now().Add(-time.Minute)
	execs := []*toolapi.ToolExecution{
		{ID: "x1", ToolName: "nmap", Status: "completed", Arguments: map[string]any{"target": "a"}, StartTime: start},
		{ID: "x2", ToolName: "nmap-advanced", Status: "failed", Arguments: map[string]any{}, StartTime: start.Add(time.Second)},
		{ID: "x3", ToolName: "sqlmap", Status: "completed", Arguments: map[string]any{}, StartTime: start.Add(2 * time.Second)},
	}
	for _, e := range execs {
		if err := store.SaveToolExecution(ctx, e); err != nil {
			t.Fatalf("SaveToolExecution(%s): %v", e.ID, err)
		}
	}

	tests := []struct {
		name     string
		status   string
		toolName string
		wantIDs  map[string]bool
	}{
		{"no filters", "", "", map[string]bool{"x1": true, "x2": true, "x3": true}},
		{"by status", "failed", "", map[string]bool{"x2": true}},
		{"tool name partial ILIKE", "", "NMAP", map[string]bool{"x1": true, "x2": true}},
		{"status AND tool name", "completed", "nmap", map[string]bool{"x1": true}},
		{"no match", "running", "", map[string]bool{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rows, err := store.LoadToolExecutionsWithPagination(ctx, 0, 50, tt.status, tt.toolName)
			if err != nil {
				t.Fatalf("Load = %v, want nil", err)
			}
			count, err := store.CountToolExecutions(ctx, tt.status, tt.toolName)
			if err != nil {
				t.Fatalf("Count = %v, want nil", err)
			}
			if count != len(rows) {
				t.Fatalf("count = %d but load returned %d rows — filter lockstep broken", count, len(rows))
			}
			if len(rows) != len(tt.wantIDs) {
				ids := []string{}
				for _, r := range rows {
					ids = append(ids, r.ID)
				}
				t.Fatalf("ids = %v, want %v", ids, tt.wantIDs)
			}
			for _, r := range rows {
				if !tt.wantIDs[r.ID] {
					t.Errorf("unexpected row %s", r.ID)
				}
			}
		})
	}

	// Pagination: page size 2 → 2 rows, count stays 3.
	rows, err := store.LoadToolExecutionsWithPagination(ctx, 0, 2, "", "")
	if err != nil || len(rows) != 2 {
		t.Fatalf("paged load = (%d, %v), want 2 rows", len(rows), err)
	}
}

// TestToolStatsRoundTrip pins the stats counters: SaveToolStats upsert,
// UpdateToolStats ADDITIVE accumulation (ON CONFLICT adds, not replaces),
// and DecreaseToolStats's floor-at-zero plus delete-on-zero behavior
// .
func TestToolStatsRoundTrip(t *testing.T) {
	t.Parallel()
	store := NewToolExecutions(newTestPool(t))
	ctx := context.Background()

	now := time.Now().Truncate(time.Second)
	if err := store.SaveToolStats(ctx, "nmap", &toolapi.ToolStats{
		ToolName: "nmap", TotalCalls: 2, SuccessCalls: 1, FailedCalls: 1, LastCallTime: &now,
	}); err != nil {
		t.Fatalf("SaveToolStats = %v, want nil", err)
	}

	stats, err := store.LoadToolStats(ctx)
	if err != nil {
		t.Fatalf("LoadToolStats = %v, want nil", err)
	}
	got, ok := stats["nmap"]
	if !ok || got.TotalCalls != 2 || got.SuccessCalls != 1 || got.FailedCalls != 1 {
		t.Fatalf("stats = %+v, want the saved counters", got)
	}

	// UpdateToolStats accumulates.
	if err := store.UpdateToolStats(ctx, "nmap", 3, 2, 1, nil); err != nil {
		t.Fatalf("UpdateToolStats = %v, want nil", err)
	}
	stats, _ = store.LoadToolStats(ctx)
	got = stats["nmap"]
	if got.TotalCalls != 5 || got.SuccessCalls != 3 || got.FailedCalls != 2 {
		t.Errorf("after update = %+v, want additive 5/3/2", got)
	}

	// Decrease below part of the counters: floor at zero, row survives.
	if err := store.DecreaseToolStats(ctx, "nmap", 4, 3, 2); err != nil {
		t.Fatalf("DecreaseToolStats = %v, want nil", err)
	}
	stats, _ = store.LoadToolStats(ctx)
	got, ok = stats["nmap"]
	if !ok || got.TotalCalls != 1 {
		t.Fatalf("after decrease = %+v, want total 1, row kept", got)
	}

	// Decrease to zero: the row is deleted entirely.
	if err := store.DecreaseToolStats(ctx, "nmap", 1, 0, 0); err != nil {
		t.Fatalf("DecreaseToolStats(to zero) = %v, want nil", err)
	}
	stats, _ = store.LoadToolStats(ctx)
	if _, ok := stats["nmap"]; ok {
		t.Error("row still present after total_calls hit zero, want deleted")
	}
}

// TestDecreaseToolStatsUnknownTool guards the transactional decrement's
// ErrNoRows branch: decrementing a tool with no stats row must Commit cleanly
// (return nil, no panic) and must never conjure a row. This is the path where
// the UPDATE matches nothing and the follow-up SELECT returns pgx.ErrNoRows —
// it has to end the transaction, not error out or leave it dangling.
func TestDecreaseToolStatsUnknownTool(t *testing.T) {
	t.Parallel()
	store := NewToolExecutions(newTestPool(t))
	ctx := context.Background()

	if err := store.DecreaseToolStats(ctx, "never-seen", 3, 2, 1); err != nil {
		t.Fatalf("DecreaseToolStats(unknown tool) = %v, want nil (clean no-op)", err)
	}
	stats, err := store.LoadToolStats(ctx)
	if err != nil {
		t.Fatalf("LoadToolStats = %v, want nil", err)
	}
	if _, ok := stats["never-seen"]; ok {
		t.Error("decrementing an unknown tool created a stats row, want none")
	}
}
