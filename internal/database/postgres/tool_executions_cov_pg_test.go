package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/toolapi"

	"github.com/jackc/pgx/v5"
)

func TestToolExecutionsSaveRoundTripAndRedaction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewToolExecutions(pool)
	if NewToolExecutions(nil) != nil {
		t.Error("NewToolExecutions(nil) must return a nil store")
	}

	start := time.Now().UTC().Truncate(time.Millisecond)
	end := start.Add(1500 * time.Millisecond)
	exec := &toolapi.ToolExecution{
		ID: "e1", ToolName: "nmap", Status: "completed",
		Arguments: map[string]any{"target": "192.0.2.5", "token": "secret-value"},
		Result:    &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "open: secret-value"}}},
		Error:     "warn secret-value",
		StartTime: start, EndTime: &end, Duration: 1500 * time.Millisecond,
	}
	var sawTool string
	store.SetArgRedactor(func(tool string, args map[string]any) map[string]any {
		sawTool = tool
		out := map[string]any{}
		for k, v := range args {
			if k == "token" {
				v = "[redacted]"
			}
			out[k] = v
		}
		return out
	})
	store.SetResultRedactor(func(s string) string { return strings.ReplaceAll(s, "secret-value", "[redacted]") })
	if err := store.SaveToolExecution(ctx, exec); err != nil {
		t.Fatal(err)
	}
	if sawTool != "nmap" {
		t.Errorf("arg redactor saw tool %q, want nmap", sawTool)
	}
	if exec.Arguments["token"] != "secret-value" {
		t.Error("the caller's argument map must not be mutated by redaction")
	}

	got, err := store.GetToolExecution(ctx, "e1")
	if err != nil {
		t.Fatal(err)
	}
	if got.Arguments["token"] != "[redacted]" || got.Arguments["target"] != "192.0.2.5" {
		t.Errorf("args = %v, want token redacted", got.Arguments)
	}
	if got.Result == nil || len(got.Result.Content) != 1 || got.Result.Content[0].Text != "open: [redacted]" {
		t.Errorf("result = %+v, want redacted text", got.Result)
	}
	if got.Error != "warn [redacted]" {
		t.Errorf("error = %q, want redacted", got.Error)
	}
	if got.EndTime == nil || !got.EndTime.Equal(end) || got.Duration != 1500*time.Millisecond || !got.StartTime.Equal(start) {
		t.Errorf("times = %v..%v dur %v", got.StartTime, got.EndTime, got.Duration)
	}

	// Upsert on the same id overwrites; absent optionals come back empty.
	if err := store.SaveToolExecution(ctx, &toolapi.ToolExecution{ID: "e1", ToolName: "nmap", Status: "running", Arguments: map[string]any{}, StartTime: start}); err != nil {
		t.Fatal(err)
	}
	got, _ = store.GetToolExecution(ctx, "e1")
	if got.Status != "running" || got.Result != nil || got.Error != "" || got.EndTime != nil || got.Duration != 0 || len(got.Arguments) != 0 {
		t.Errorf("after upsert = %+v, want optional fields cleared", got)
	}

	// Unserialisable arguments degrade to an empty object rather than failing the save.
	if err := store.SaveToolExecution(ctx, &toolapi.ToolExecution{ID: "e2", ToolName: "t", Status: "completed", Arguments: map[string]any{"c": make(chan int)}, StartTime: start}); err != nil {
		t.Fatalf("save with unserialisable args = %v, want nil", err)
	}
	if g, _ := store.GetToolExecution(ctx, "e2"); g == nil || len(g.Arguments) != 0 {
		t.Errorf("e2 = %+v, want empty arguments", g)
	}

	if _, err := store.GetToolExecution(ctx, "missing"); !errors.Is(err, pgx.ErrNoRows) {
		t.Errorf("Get(missing) = %v, want pgx.ErrNoRows", err)
	}
}

func TestToolExecutionsTolerateMalformedStoredRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	store := NewToolExecutions(pool)
	if _, err := pool.Exec(ctx, `INSERT INTO harness.tool_executions (id, tool_name, arguments, status, result, error, start_time)
		VALUES ('bad', 'tool', '[1,2]'::jsonb, 'completed', 'not json', '', now())`); err != nil {
		t.Fatal(err)
	}
	got, err := store.GetToolExecution(ctx, "bad")
	if err != nil {
		t.Fatal(err)
	}
	if got.Arguments == nil || len(got.Arguments) != 0 || got.Result != nil || got.Error != "" {
		t.Errorf("malformed row = %+v, want empty args, nil result", got)
	}
}

func TestToolExecutionsListDeleteAndByIDs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewToolExecutions(newTestPool(t))
	base := time.Now().UTC().Add(-time.Hour)
	for i, id := range []string{"a", "b", "c", "d"} {
		if err := store.SaveToolExecution(ctx, &toolapi.ToolExecution{
			ID: id, ToolName: "tool-" + id, Status: "completed", Arguments: map[string]any{}, StartTime: base.Add(time.Duration(i) * time.Minute),
		}); err != nil {
			t.Fatal(err)
		}
	}

	all, err := store.LoadToolExecutions(ctx)
	if err != nil || len(all) != 4 || all[0].ID != "d" {
		t.Fatalf("LoadToolExecutions = %d, %v, want 4 newest-first", len(all), err)
	}
	// limit<=0 falls back to the default; limit above the cap is clamped; offset pages.
	if rows, _ := store.LoadToolExecutionsWithPagination(ctx, 0, -5, "", ""); len(rows) != 4 {
		t.Errorf("negative limit = %d rows, want default page", len(rows))
	}
	if rows, _ := store.LoadToolExecutionsWithPagination(ctx, 0, 1_000_000, "", ""); len(rows) != 4 {
		t.Errorf("huge limit = %d rows, want clamped but complete", len(rows))
	}
	if rows, _ := store.LoadToolExecutionsWithPagination(ctx, 3, 10, "", ""); len(rows) != 1 || rows[0].ID != "a" {
		t.Errorf("offset page = %+v", rows)
	}

	if none, err := store.GetToolExecutionsByIDs(ctx, nil); err != nil || none == nil || len(none) != 0 {
		t.Errorf("by ids(nil) = %#v, %v, want empty non-nil", none, err)
	}
	byIDs, err := store.GetToolExecutionsByIDs(ctx, []string{"a", "c", "zzz"})
	if err != nil || len(byIDs) != 2 {
		t.Fatalf("by ids = %d, %v, want 2", len(byIDs), err)
	}

	if err := store.DeleteToolExecution(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteToolExecutions(ctx, nil); err != nil {
		t.Errorf("DeleteToolExecutions(nil) = %v, want nil", err)
	}
	if err := store.DeleteToolExecutions(ctx, []string{"b", "c"}); err != nil {
		t.Fatal(err)
	}
	if n, err := store.CountToolExecutions(ctx, "", ""); err != nil || n != 1 {
		t.Errorf("remaining = %d, %v, want 1", n, err)
	}
}

func TestToolStatsLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewToolExecutions(newTestPool(t))
	when := time.Now().UTC().Truncate(time.Second)

	if err := store.SaveToolStats(ctx, "nmap", &toolapi.ToolStats{TotalCalls: 5, SuccessCalls: 4, FailedCalls: 1, LastCallTime: &when}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveToolStats(ctx, "bare", &toolapi.ToolStats{TotalCalls: 1}); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateToolStats(ctx, "nmap", 2, 1, 1, nil); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateToolStats(ctx, "new", 1, 1, 0, &when); err != nil {
		t.Fatal(err)
	}
	stats, err := store.LoadToolStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	n := stats["nmap"]
	if n == nil || n.TotalCalls != 7 || n.SuccessCalls != 5 || n.FailedCalls != 2 || n.LastCallTime == nil || !n.LastCallTime.Equal(when) {
		t.Errorf("nmap = %+v, want 7/5/2 with last call kept", n)
	}
	if b := stats["bare"]; b == nil || b.LastCallTime != nil {
		t.Errorf("bare = %+v, want nil last call", b)
	}
	if nw := stats["new"]; nw == nil || nw.TotalCalls != 1 {
		t.Errorf("new = %+v", nw)
	}

	// Partial decrease floors at zero per column; the row survives while total > 0.
	if err := store.DecreaseToolStats(ctx, "nmap", 3, 10, 0); err != nil {
		t.Fatal(err)
	}
	stats, _ = store.LoadToolStats(ctx)
	if n := stats["nmap"]; n == nil || n.TotalCalls != 4 || n.SuccessCalls != 0 || n.FailedCalls != 2 {
		t.Errorf("after partial decrease = %+v, want 4/0/2", n)
	}
	// Reaching zero total deletes the row.
	if err := store.DecreaseToolStats(ctx, "nmap", 99, 0, 0); err != nil {
		t.Fatal(err)
	}
	if stats, _ = store.LoadToolStats(ctx); stats["nmap"] != nil {
		t.Errorf("nmap row still present at zero total: %+v", stats["nmap"])
	}
	// Unknown tool: no-op commit.
	if err := store.DecreaseToolStats(ctx, "ghost", 1, 1, 1); err != nil {
		t.Errorf("decrease unknown = %v, want nil", err)
	}
}

func TestToolExecutionsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewToolExecutions(closedPoolForStoreCov(t))
	now := time.Now()
	errs := map[string]error{}
	errs["Save"] = store.SaveToolExecution(ctx, &toolapi.ToolExecution{ID: "x", ToolName: "t", Status: "s", Arguments: map[string]any{}, StartTime: now})
	_, errs["Count"] = store.CountToolExecutions(ctx, "", "")
	_, errs["Load"] = store.LoadToolExecutions(ctx)
	_, errs["Get"] = store.GetToolExecution(ctx, "x")
	errs["Delete"] = store.DeleteToolExecution(ctx, "x")
	errs["DeleteMany"] = store.DeleteToolExecutions(ctx, []string{"x"})
	_, errs["ByIDs"] = store.GetToolExecutionsByIDs(ctx, []string{"x"})
	errs["SaveStats"] = store.SaveToolStats(ctx, "t", &toolapi.ToolStats{})
	_, errs["LoadStats"] = store.LoadToolStats(ctx)
	errs["UpdateStats"] = store.UpdateToolStats(ctx, "t", 1, 1, 0, nil)
	errs["DecreaseStats"] = store.DecreaseToolStats(ctx, "t", 1, 1, 0)
	for name, err := range errs {
		if err == nil {
			t.Errorf("%s on closed pool = nil, want error", name)
		}
	}
}

func TestDecreaseToolStatsDatabaseFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("update fails when the table is gone", func(t *testing.T) {
		t.Parallel()
		pool := newTestPool(t)
		store := NewToolExecutions(pool)
		if _, err := pool.Exec(ctx, `DROP TABLE harness.tool_stats`); err != nil {
			t.Fatal(err)
		}
		if err := store.DecreaseToolStats(ctx, "t", 1, 1, 0); err == nil {
			t.Error("DecreaseToolStats = nil, want error")
		}
		if _, err := store.LoadToolStats(ctx); err == nil {
			t.Error("LoadToolStats = nil, want error")
		}
	})

	t.Run("zero-row cleanup failure is reported and rolled back", func(t *testing.T) {
		t.Parallel()
		pool := newTestPool(t)
		store := NewToolExecutions(pool)
		if err := store.UpdateToolStats(ctx, "t", 1, 1, 0, nil); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `
			CREATE FUNCTION harness.refuse_stats_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'delete refused'; END $$;
			CREATE TRIGGER refuse_stats_delete BEFORE DELETE ON harness.tool_stats FOR EACH ROW EXECUTE FUNCTION harness.refuse_stats_delete()`); err != nil {
			t.Fatal(err)
		}
		if err := store.DecreaseToolStats(ctx, "t", 1, 1, 0); err == nil || !strings.Contains(err.Error(), "delete refused") {
			t.Fatalf("DecreaseToolStats = %v, want the delete failure", err)
		}
		stats, err := store.LoadToolStats(ctx)
		if err != nil || stats["t"] == nil || stats["t"].TotalCalls != 1 {
			t.Errorf("stats after failed decrease = %+v, %v, want original row (rolled back)", stats["t"], err)
		}
	})
}
