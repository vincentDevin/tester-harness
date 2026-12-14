package report

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

func TestReportListsDeviations(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "deviation-report", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	b := NewBuilder(engs, pgdb.NewToolRuns(pool), nil)
	b.SetRoEs(roes)
	b.SetDeviations(pgdb.NewDeviations(pool))
	at := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	build := func() string {
		t.Helper()
		rep, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return render(t, rep, FormatMarkdown)
	}
	if out := build(); !strings.Contains(out, "## Deviations") || !strings.Contains(out, "No off-script action was approved") {
		t.Errorf("no deviations yet:\n%s", out)
	}

	if _, err := roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"scope":{"hostnames":["app.example.com"]},"deviation":{"max_approved":2}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	signed, err := roes.Sign(ctx, pgdb.SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	approvals := pgdb.NewApprovals(pool)
	req, err := approvals.Create(ctx, pgdb.CreateApprovalInput{EngagementID: eng.ID, ToolName: "hydra", Reason: "no rule decided it",
		Rule: "intercept_ask", RoEID: signed.RoE.ID, Deviation: "tool", Args: map[string]any{"argv": []string{"ssh://app.example.com"}},
		ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Decide(ctx, req.ID, true, "alice", "one-off check"); err != nil {
		t.Fatal(err)
	}
	out := build()
	for _, want := range []string{"| tool | hydra | `{\"argv\":[\"ssh://app.example.com\"]}` | alice |", "| v1 | one-off check |",
		"Under Rules of Engagement v1: 1 of 2 permitted deviations approved."} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}

	if _, err := pool.Exec(ctx, `UPDATE harness.roe_documents SET document = '{"scope":"x"}' WHERE id = $1`, signed.RoE.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at}); err == nil {
		t.Error("a report over an unreadable deviation policy succeeded")
	}
}

func TestRenderDeviationsWithoutACap(t *testing.T) {
	var sb strings.Builder
	writeDeviations(&sb, Report{Deviations: &DeviationsSummary{Items: []Deviation{{ApprovalID: 3, Category: "exploit", Tool: "metasploit",
		ApprovedBy: "bob", Assurance: pgdb.AssuranceSigned}}, InForce: &DeviationBudget{RoEVersion: 2, Approved: 1}}})
	for _, want := range []string{"| #3 | exploit | metasploit | — | bob (signed) | — | — | — |", "1 deviations approved; the version sets no cap"} {
		if !strings.Contains(sb.String(), want) {
			t.Errorf("render lacks %q:\n%s", want, sb.String())
		}
	}
}
