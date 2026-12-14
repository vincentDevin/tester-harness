package postgres

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestActivityNilReceivers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewActivityEvents(nil) != nil {
		t.Error("NewActivityEvents(nil) should be nil")
	}
	var s *ActivityEvents
	if err := s.Insert(ctx, ActivityEventInsert{}); err != nil {
		t.Errorf("Insert nil = %v", err)
	}
	if err := s.InsertBatch(ctx, []ActivityEventInsert{{}}); err != nil {
		t.Errorf("InsertBatch nil = %v", err)
	}
	if n, err := s.CountRows(ctx); n != 0 || err != nil {
		t.Errorf("CountRows nil = %d %v", n, err)
	}
	if n, err := s.PruneOlderThan(ctx, time.Now(), 0, 0); n != 0 || err != nil {
		t.Errorf("PruneOlderThan nil = %d %v", n, err)
	}
	if n, err := s.PruneToMaxRows(ctx, 1, 0, 0); n != 0 || err != nil {
		t.Errorf("PruneToMaxRows nil = %d %v", n, err)
	}
	if _, err := s.List(ctx, ActivityFilter{}); err == nil {
		t.Error("List nil should fail")
	}
	if err := s.Stream(ctx, ActivityFilter{}, nil); err == nil {
		t.Error("Stream nil should fail")
	}
	if _, err := s.ToolCallCounts(ctx, nil); err == nil {
		t.Error("ToolCallCounts nil should fail")
	}
	if _, err := s.Summary(ctx, nil); err == nil {
		t.Error("Summary nil should fail")
	}
	if _, err := s.CountByType(ctx); err == nil {
		t.Error("CountByType nil should fail")
	}
}

func TestActivityClosedPool(t *testing.T) {
	t.Parallel()
	s := NewActivityEvents(covbClosedPool(t))
	ctx := context.Background()
	if err := s.Insert(ctx, ActivityEventInsert{EventType: "x", Source: "s"}); err == nil {
		t.Error("Insert")
	}
	if err := s.InsertBatch(ctx, []ActivityEventInsert{{EventType: "x", Source: "s"}}); err == nil {
		t.Error("InsertBatch")
	}
	if _, err := s.CountRows(ctx); err == nil {
		t.Error("CountRows")
	}
	if _, err := s.PruneOlderThan(ctx, time.Now(), 10, 0); err == nil {
		t.Error("PruneOlderThan")
	}
	if _, err := s.PruneToMaxRows(ctx, 1, 10, 0); err == nil {
		t.Error("PruneToMaxRows")
	}
	if _, err := s.List(ctx, ActivityFilter{}); err == nil {
		t.Error("List")
	}
	if err := s.Stream(ctx, ActivityFilter{}, func(ActivityEventRow) error { return nil }); err == nil {
		t.Error("Stream")
	}
	if _, err := s.ToolCallCounts(ctx, nil); err == nil {
		t.Error("ToolCallCounts")
	}
	if _, err := s.Summary(ctx, time.UTC); err == nil {
		t.Error("Summary")
	}
	if _, err := s.CountByType(ctx); err == nil {
		t.Error("CountByType")
	}
}

func TestActivityStreamFiltersAndRows(t *testing.T) {
	t.Parallel()
	pool, store, eng := covbEngagement(t, "act")
	s := NewActivityEvents(pool)
	ctx := context.Background()
	now := time.Now().UTC()

	if err := s.Insert(ctx, ActivityEventInsert{
		EventID: "e1", EventType: "tool_call", Source: "mcp", ConnID: "c1", EngagementID: eng.ID,
		TargetID: eng.TargetIDString(), ToolName: "nmap", Status: "completed", Title: "scan alpha",
		Severity: "info", DurationMS: 12, Payload: map[string]any{"needle": "zebra"}, CreatedAt: now.Add(-2 * time.Minute),
	}); err != nil {
		t.Fatal(err)
	}
	// Unparseable target id is dropped on insert; no event id / payload defaults.
	if err := s.Insert(ctx, ActivityEventInsert{EventType: "llm_call", Source: "agent", TargetID: "not-a-uuid"}); err != nil {
		t.Fatal(err)
	}

	var got []ActivityEventRow
	collect := func(r ActivityEventRow) error { got = append(got, r); return nil }
	if err := s.Stream(ctx, ActivityFilter{}, collect); err != nil || len(got) != 2 {
		t.Fatalf("stream all = %d %v", len(got), err)
	}
	if got[0].Type != "llm_call" || got[0].ID != "" || got[0].TargetID != "" || got[0].EngagementID != 0 {
		t.Errorf("sparse row = %+v", got[0])
	}
	full := got[1]
	if full.ID != "e1" || full.ConnID != "c1" || full.ToolName != "nmap" || full.DurationMS != 12 ||
		full.EngagementID != eng.ID || full.TargetID != eng.TargetIDString() || full.Payload["needle"] != "zebra" {
		t.Errorf("full row = %+v", full)
	}

	count := func(f ActivityFilter) int {
		rows, err := s.List(ctx, f)
		if err != nil {
			t.Fatalf("List(%+v): %v", f, err)
		}
		return len(rows)
	}
	for name, tc := range map[string]struct {
		f    ActivityFilter
		want int
	}{
		"target":        {ActivityFilter{TargetID: eng.TargetIDString()}, 1},
		"bad target":    {ActivityFilter{TargetID: "nope"}, 0},
		"engagement":    {ActivityFilter{EngagementID: eng.ID}, 1},
		"source":        {ActivityFilter{Source: "agent"}, 1},
		"type":          {ActivityFilter{Type: "tool_call"}, 1},
		"conn":          {ActivityFilter{ConnID: "c1"}, 1},
		"since":         {ActivityFilter{Since: now.Add(-time.Hour)}, 2},
		"since recent":  {ActivityFilter{Since: now.Add(-time.Minute)}, 1},
		"until":         {ActivityFilter{Until: now.Add(-time.Minute)}, 1},
		"query payload": {ActivityFilter{Query: "ZEBRA"}, 1},
		"query title":   {ActivityFilter{Query: "alpha"}, 1},
		"query tool":    {ActivityFilter{Query: "nmap"}, 1},
		"query none":    {ActivityFilter{Query: "missing"}, 0},
		"offset":        {ActivityFilter{Offset: 1}, 1},
		"limit":         {ActivityFilter{Limit: 1}, 1},
		"limit capped":  {ActivityFilter{Limit: 5000}, 2},
	} {
		if n := count(tc.f); n != tc.want {
			t.Errorf("%s: got %d want %d", name, n, tc.want)
		}
	}

	stop := errors.New("stop")
	if err := s.Stream(ctx, ActivityFilter{}, func(ActivityEventRow) error { return stop }); !errors.Is(err, stop) {
		t.Errorf("stream callback error = %v", err)
	}

	// ToolCallCounts: the in-progress engagement counts distinct event ids.
	for i := 0; i < 2; i++ {
		_ = s.Insert(ctx, ActivityEventInsert{EventID: "dup", EventType: "tool_call", Source: "mcp", EngagementID: eng.ID, ToolName: "curl"})
	}
	counts, err := s.ToolCallCounts(ctx, nil)
	if err != nil || counts[eng.ID] != 2 {
		t.Errorf("ToolCallCounts = %v %v", counts, err)
	}
	counts, _ = s.ToolCallCounts(ctx, []string{"curl", "nmap"})
	if counts[eng.ID] != 0 {
		t.Errorf("excluded counts = %v", counts)
	}
	if _, err := store.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	counts, _ = s.ToolCallCounts(ctx, nil)
	if len(counts) != 0 {
		t.Errorf("finished counts = %v", counts)
	}
}

func TestActivityPruneChunked(t *testing.T) {
	t.Parallel()
	s := NewActivityEvents(newTestPool(t))
	ctx := context.Background()
	old := time.Now().Add(-48 * time.Hour)

	var batch []ActivityEventInsert
	for i := 0; i < 7; i++ {
		batch = append(batch, ActivityEventInsert{EventID: fmt.Sprintf("old-%d", i), EventType: "x", Source: "s", CreatedAt: old})
	}
	for i := 0; i < 6; i++ {
		batch = append(batch, ActivityEventInsert{EventID: fmt.Sprintf("new-%d", i), EventType: "x", Source: "s"})
	}
	if err := s.InsertBatch(ctx, batch); err != nil {
		t.Fatal(err)
	}
	// Chunk smaller than the backlog forces the pause between rounds.
	n, err := s.PruneOlderThan(ctx, time.Now().Add(-time.Hour), 3, time.Millisecond)
	if err != nil || n != 7 {
		t.Fatalf("PruneOlderThan = %d %v", n, err)
	}
	if n, _ := s.PruneToMaxRows(ctx, 100, 0, 0); n != 0 {
		t.Errorf("under cap pruned %d", n)
	}
	if n, _ := s.PruneToMaxRows(ctx, 0, 0, 0); n != 0 {
		t.Errorf("zero cap pruned %d", n)
	}
	n, err = s.PruneToMaxRows(ctx, 2, 2, time.Millisecond)
	if err != nil || n != 4 {
		t.Fatalf("PruneToMaxRows = %d %v", n, err)
	}
	if left, _ := s.CountRows(ctx); left != 2 {
		t.Errorf("rows left = %d", left)
	}

	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.PruneOlderThan(cancelled, time.Now(), 1, 0); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled PruneOlderThan = %v", err)
	}
	// Cancel while sleeping between chunks.
	for i := 0; i < 4; i++ {
		_ = s.Insert(ctx, ActivityEventInsert{EventType: "x", Source: "s"})
	}
	mid, cancelMid := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelMid()
	if _, err := s.PruneToMaxRows(mid, 1, 1, time.Hour); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("sleeping PruneToMaxRows = %v", err)
	}
	mid2, cancelMid2 := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancelMid2()
	if _, err := s.PruneOlderThan(mid2, time.Now().Add(time.Hour), 1, time.Hour); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("sleeping PruneOlderThan = %v", err)
	}
}

func TestActivityBatchRejectsBadRow(t *testing.T) {
	t.Parallel()
	s := NewActivityEvents(newTestPool(t))
	ctx := context.Background()
	// The second row violates the engagement foreign key; the batch rolls back.
	err := s.InsertBatch(ctx, []ActivityEventInsert{
		{EventType: "x", Source: "s"},
		{EventType: "x", Source: "s", EngagementID: 424242},
	})
	if err == nil {
		t.Fatal("batch with a dangling engagement id should fail")
	}
	if n, _ := s.CountRows(ctx); n != 0 {
		t.Errorf("failed batch left %d rows", n)
	}
}
