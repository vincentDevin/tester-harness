package postgres

import (
	"context"
	"testing"
	"time"
)

func TestSkillStatsNilPoolAndClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewSkillStatsStore(nil) != nil {
		t.Error("NewSkillStatsStore(nil) must return a nil store")
	}
	store := NewSkillStatsStore(closedPoolForStoreCov(t))
	now := time.Now()
	if err := store.SaveSkillStats(ctx, "s", &SkillStats{LastCallTime: &now}); err == nil {
		t.Error("SaveSkillStats on closed pool = nil, want error")
	}
	if _, err := store.LoadSkillStats(ctx); err == nil {
		t.Error("LoadSkillStats on closed pool = nil, want error")
	}
	if err := store.UpdateSkillStats(ctx, "s", 1, 1, 0, nil); err == nil {
		t.Error("UpdateSkillStats on closed pool = nil, want error")
	}
	if err := store.ClearSkillStats(ctx); err == nil {
		t.Error("ClearSkillStats on closed pool = nil, want error")
	}
	if err := store.ClearSkillStatsByName(ctx, "s"); err == nil {
		t.Error("ClearSkillStatsByName on closed pool = nil, want error")
	}
}

func TestSkillStatsSaveOverwritesAndUpdateKeepsLastCall(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewSkillStatsStore(newTestPool(t))
	when := time.Now().UTC().Truncate(time.Second)

	if err := store.SaveSkillStats(ctx, "s", &SkillStats{TotalCalls: 5, SuccessCalls: 4, FailedCalls: 1, LastCallTime: &when}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveSkillStats(ctx, "s", &SkillStats{TotalCalls: 1, SuccessCalls: 1}); err != nil {
		t.Fatal(err)
	}
	got, err := store.LoadSkillStats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s := got["s"]; s == nil || s.TotalCalls != 1 || s.SuccessCalls != 1 || s.FailedCalls != 0 || s.LastCallTime != nil {
		t.Fatalf("after overwrite = %+v, want counters replaced and nil last call", s)
	}

	if err := store.UpdateSkillStats(ctx, "s", 1, 0, 1, &when); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateSkillStats(ctx, "s", 1, 1, 0, nil); err != nil {
		t.Fatal(err)
	}
	got, _ = store.LoadSkillStats(ctx)
	s := got["s"]
	if s == nil || s.TotalCalls != 3 || s.SuccessCalls != 2 || s.FailedCalls != 1 {
		t.Fatalf("after updates = %+v, want 3/2/1", s)
	}
	if s.LastCallTime == nil || !s.LastCallTime.Equal(when) {
		t.Errorf("LastCallTime = %v, want %v retained when update passes nil", s.LastCallTime, when)
	}
}
