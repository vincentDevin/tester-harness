package postgres

import (
	"context"
	"testing"
	"time"
)

// TestSkillStatsRoundTrip pins the skill counter store, mirroring the tool
// stats semantics: save, additive update, clear-by-name, clear-all
// .
func TestSkillStatsRoundTrip(t *testing.T) {
	t.Parallel()
	store := NewSkillStatsStore(newTestPool(t))
	ctx := context.Background()

	now := time.Now().Truncate(time.Second)
	if err := store.SaveSkillStats(ctx, "sql-injection-testing", &SkillStats{
		SkillName: "sql-injection-testing", TotalCalls: 2, SuccessCalls: 2, FailedCalls: 0, LastCallTime: &now,
	}); err != nil {
		t.Fatalf("SaveSkillStats = %v, want nil", err)
	}
	if err := store.UpdateSkillStats(ctx, "xss-testing", 1, 0, 1, &now); err != nil {
		t.Fatalf("UpdateSkillStats(new row) = %v, want nil", err)
	}
	if err := store.UpdateSkillStats(ctx, "xss-testing", 2, 1, 1, nil); err != nil {
		t.Fatalf("UpdateSkillStats(accumulate) = %v, want nil", err)
	}

	stats, err := store.LoadSkillStats(ctx)
	if err != nil {
		t.Fatalf("LoadSkillStats = %v, want nil", err)
	}
	sqli, xss := stats["sql-injection-testing"], stats["xss-testing"]
	if sqli == nil || sqli.TotalCalls != 2 {
		t.Errorf("sqli stats = %+v, want total 2", sqli)
	}
	if xss == nil || xss.TotalCalls != 3 || xss.FailedCalls != 2 {
		t.Errorf("xss stats = %+v, want additive 3 total / 2 failed", xss)
	}

	if err := store.ClearSkillStatsByName(ctx, "xss-testing"); err != nil {
		t.Fatalf("ClearSkillStatsByName = %v, want nil", err)
	}
	stats, _ = store.LoadSkillStats(ctx)
	if _, ok := stats["xss-testing"]; ok {
		t.Error("xss stats still present after ClearSkillStatsByName")
	}
	if _, ok := stats["sql-injection-testing"]; !ok {
		t.Error("sqli stats vanished — clear-by-name must not clear others")
	}

	if err := store.ClearSkillStats(ctx); err != nil {
		t.Fatalf("ClearSkillStats = %v, want nil", err)
	}
	if stats, _ := store.LoadSkillStats(ctx); len(stats) != 0 {
		t.Errorf("stats after clear-all = %d, want 0", len(stats))
	}
}
