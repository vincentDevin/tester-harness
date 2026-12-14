package postgres

import (
	"context"
	"fmt"
	"testing"
)

// Every statement a store sends goes through the fault hook, in the pool and
// in its transactions: a failure anywhere comes back as an error, and a
// transaction that fails leaves nothing behind.
func TestFaultsReachEveryStatement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	targets := NewTargets(p)
	activity := NewActivityEvents(p)
	engs := NewEngagements(p)
	engs.SetTargets(targets)
	eng, err := engs.Start(ctx, Engagement{Name: "faults", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	f := withFaults(p)
	// failed checks a case failed at least one statement of each kind named.
	failed := func(t *testing.T, got map[string]int, kinds ...string) {
		t.Helper()
		for _, k := range kinds {
			if got[k] == 0 {
				t.Errorf("failed %v, want a %s among them", got, k)
			}
		}
	}

	t.Run("pool row", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			_, err := targets.Create(ctx, CreateTargetInput{Name: "t", Kind: "domain", PrimaryIdentifier: fmt.Sprintf("row%d.example.com", run)})
			return err
		})
		failed(t, got, stmtRow)
	})
	t.Run("pool exec and query", func(t *testing.T) {
		got := failEachStatement(t, p, f, false, func(run int) error {
			tg, err := targets.Create(ctx, CreateTargetInput{Name: "t", Kind: "domain", PrimaryIdentifier: fmt.Sprintf("exec%d.example.com", run)})
			if err != nil {
				return err
			}
			if err := targets.SoftDelete(ctx, tg.ID); err != nil {
				return err
			}
			_, _, err = targets.List(ctx, TargetFilter{})
			return err
		})
		failed(t, got, stmtRow, stmtExec, stmtQuery, stmtQuery+" read")
	})
	t.Run("transaction batch and commit", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(run int) error {
			return activity.InsertBatch(ctx, []ActivityEventInsert{
				{EventID: fmt.Sprintf("a%d", run), EventType: "tool_call", Source: "agent", Status: "completed"},
				{EventID: fmt.Sprintf("b%d", run), EventType: "tool_call", Source: "agent", Status: "failed"},
			})
		})
		failed(t, got, stmtBegin, stmtBatch, stmtBatch+" read", stmtCommit)
	})
	t.Run("read-only transaction", func(t *testing.T) {
		got := failEachStatement(t, p, f, true, func(int) error {
			_, err := engs.AssetGraph(ctx, eng.ID)
			return err
		})
		failed(t, got, stmtBegin, stmtQuery)
	})
}
