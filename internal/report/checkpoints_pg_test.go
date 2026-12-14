package report

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

func TestReportListsCheckpoints(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "checkpoint-report", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewCheckpoints(pool)
	b := NewBuilder(engs, pgdb.NewToolRuns(pool), nil)
	b.SetCheckpoints(store)
	at := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	build := func() string {
		t.Helper()
		rep, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return render(t, rep, FormatMarkdown)
	}
	if out := build(); !strings.Contains(out, "The agent put no questions to the operator.") {
		t.Errorf("no checkpoints:\n%s", out)
	}
	first, _ := store.Open(ctx, pgdb.OpenCheckpointInput{EngagementID: eng.ID, Blocking: true, Title: "Pivot", Question: "Go deeper?\nOr | stop?", Options: []string{"no"}})
	if _, err := store.Answer(ctx, pgdb.AnswerCheckpointInput{ID: first.ID, Choice: "no", Answer: "stay", AnsweredBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Open(ctx, pgdb.OpenCheckpointInput{EngagementID: eng.ID, Title: "Later", Question: "Anything else?"}); err != nil {
		t.Fatal(err)
	}
	out := build()
	for _, want := range []string{"| #", "**Pivot**: Go deeper? Or \\| stop? | yes | answered | no stay | alice |", "**Later**: Anything else? | no | open | — | — | — |"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
	if strings.Index(out, "Pivot") > strings.Index(out, "Later") {
		t.Error("checkpoints are not oldest first")
	}
	if _, err := pool.Exec(ctx, `UPDATE harness.operator_checkpoints SET options = '"x"'`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at}); err == nil {
		t.Error("a report over unreadable checkpoints succeeded")
	}
}
