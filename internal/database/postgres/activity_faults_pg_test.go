package postgres

import (
	"context"
	"fmt"
	"testing"
	"time"

	"tester-harness/internal/events"
)

// The activity log's inserts take the chain's ordering lock and send a batch
// in one transaction: whichever statement fails, none of the rows are added.
func TestAudActivityInsertIsAtomic(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	acts := NewActivityEvents(p)
	f := withFaults(p)

	t.Run("batch", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			return acts.InsertBatch(ctx, []ActivityEventInsert{
				{EventID: fmt.Sprintf("a%d", run), EventType: events.TypeToolCall, Source: events.SourceAgent, Status: "completed"},
				{EventID: fmt.Sprintf("b%d", run), EventType: events.TypeToolCall, Source: events.SourceAgent, Status: "failed"},
			})
		})
		audExpect(t, got, stmtBegin, stmtExec, stmtBatch, stmtBatch+" read", stmtCommit)
	})
	t.Run("single row", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			return acts.Insert(ctx, ActivityEventInsert{EventID: fmt.Sprintf("s%d", run), EventType: events.TypeToolCall, Source: events.SourceAgent})
		})
		audExpect(t, got, stmtBegin, stmtBatch, stmtCommit)
	})
	t.Run("the chain stays hash-linked after a failed insert", func(t *testing.T) {
		if _, err := acts.SealChain(ctx, 0); err != nil {
			t.Fatal(err)
		}
		v, err := acts.VerifyChain(ctx)
		if err != nil || !v.Intact || v.Checked == 0 {
			t.Errorf("verification = %+v, %v", v, err)
		}
	})
}

// Reads, counts and prunes of the activity log surface each failure.
func TestAudActivityReadsAndPrunesFail(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	acts := NewActivityEvents(p)
	engs := NewEngagements(p)
	engs.SetTargets(NewTargets(p))
	eng, err := engs.Start(ctx, Engagement{Name: "faulty", Target: "app.example.com", Status: EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	tenant := eng.TargetIDString()
	old := time.Now().Add(-48 * time.Hour)
	seed := func(n int, at time.Time) {
		t.Helper()
		ins := make([]ActivityEventInsert, n)
		for i := range ins {
			ins[i] = ActivityEventInsert{EventID: fmt.Sprintf("e%d-%d", at.UnixNano(), i), EventType: events.TypeToolCall, Source: events.SourceAgent,
				EngagementID: eng.ID, TargetID: tenant, ToolName: "nmap", Status: "completed", Title: "scan", CreatedAt: at}
		}
		if err := acts.InsertBatch(ctx, ins); err != nil {
			t.Fatal(err)
		}
	}
	seed(3, time.Now())
	if err := acts.Insert(ctx, ActivityEventInsert{EventType: "llm_call", Source: events.SourceAgent,
		Payload: map[string]any{"cost_cents": 3, "total_tokens": 100}}); err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)

	t.Run("list and stream", func(t *testing.T) {
		filter := ActivityFilter{TargetID: tenant, EngagementID: eng.ID, Source: events.SourceAgent, Type: events.TypeToolCall,
			Since: time.Now().Add(-time.Hour), Until: time.Now().Add(time.Hour), Query: "nmap", Limit: 10}
		got := failEachStatement(t, p, f, true, func(int) error {
			rows, err := acts.List(ctx, filter)
			if err == nil && len(rows) == 0 {
				return fmt.Errorf("List found nothing")
			}
			if err != nil {
				return err
			}
			return acts.Stream(ctx, filter, func(ActivityEventRow) error { return nil })
		})
		audExpect(t, got, stmtQuery, stmtQuery+" read")
	})
	t.Run("counts", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			if _, err := acts.CountRows(ctx); err != nil {
				return err
			}
			if _, err := acts.CountByType(ctx); err != nil {
				return err
			}
			_, err := acts.ToolCallCounts(ctx, []string{"other"})
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("summary", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := acts.Summary(ctx, time.UTC)
			return err
		})
		audExpect(t, got, stmtRow, stmtQuery, stmtQuery+" read")
	})
	t.Run("prune by age", func(t *testing.T) {
		seed(5, old)
		got := failEachStatement(t, p, f, false, func(int) error {
			_, err := acts.PruneOlderThan(ctx, time.Now().Add(-24*time.Hour), 2, 0)
			return err
		})
		audExpect(t, got, stmtExec)
	})
	t.Run("prune to a row cap", func(t *testing.T) {
		seed(5, old.Add(time.Minute))
		got := failEachStatement(t, p, f, false, func(int) error {
			_, err := acts.PruneToMaxRows(ctx, 2, 2, 0)
			return err
		})
		audExpect(t, got, stmtRow, stmtExec)
	})
}

// Defaults and degenerate inputs of the activity store: no location, a
// payload that cannot be encoded, no chunk size.
func TestAudActivityDefaults(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	acts := NewActivityEvents(newTestPool(t))
	if err := acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeToolCall, Source: events.SourceAgent,
		Payload: map[string]any{"bad": make(chan int)}}); err != nil {
		t.Fatalf("Insert of a payload that cannot be encoded = %v", err)
	}
	rows, err := acts.List(ctx, ActivityFilter{})
	if err != nil || len(rows) != 1 || len(rows[0].Payload) != 0 {
		t.Fatalf("List = %+v, %v; want the row with an empty payload", rows, err)
	}
	if s, err := acts.Summary(ctx, nil); err != nil || !s.Enabled {
		t.Errorf("Summary with no location = %+v, %v", s, err)
	}
	if n, err := acts.PruneOlderThan(ctx, time.Now().Add(time.Hour), 0, 0); err != nil || n != 1 {
		t.Errorf("PruneOlderThan with no chunk size = %d, %v", n, err)
	}
	for range 2 {
		if err := acts.Insert(ctx, ActivityEventInsert{EventType: events.TypeToolCall, Source: events.SourceAgent}); err != nil {
			t.Fatal(err)
		}
	}
	if n, err := acts.PruneToMaxRows(ctx, 1, 0, 0); err != nil || n != 1 {
		t.Errorf("PruneToMaxRows with no chunk size = %d, %v", n, err)
	}
	var none *EvidenceIndex
	if _, err := none.ForFinding(ctx, 1, EvidenceKindProof); err == nil {
		t.Error("ForFinding on no index succeeded")
	}
}
