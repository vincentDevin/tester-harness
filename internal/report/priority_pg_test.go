package report

import (
	"context"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

func TestReportShowsFindingPriority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)

	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	runsStore := pgdb.NewToolRuns(pool)
	auths := pgdb.NewAuthorizations(pool)
	fp := pgdb.NewFindingPriority(pool)

	eng, err := engStore.Start(ctx, pgdb.Engagement{
		Name: "prio-report", Target: "prio-report.example.com", Scope: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}
	fid, _, err := engStore.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Unauthenticated RCE", Severity: "CRITICAL", Fingerprint: "fp-prio-report",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	if _, err := fp.Recompute(ctx, fid); err != nil {
		t.Fatalf("Recompute: %v", err)
	}

	at := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)

	// Without a priority store, the report carries no priority — existing
	// reports and their goldens are unchanged.
	bare, err := NewBuilder(engStore, runsStore, auths).Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatalf("Build (no priority): %v", err)
	}
	if len(bare.Findings) != 1 || bare.Findings[0].Priority != "" {
		t.Fatalf("finding carried a priority without a store: %+v", bare.Findings)
	}

	// With the store wired, the finding shows its stored decision and rationale.
	b := NewBuilder(engStore, runsStore, auths)
	b.SetPriority(fp)
	rep, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatalf("Build (with priority): %v", err)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(rep.Findings))
	}
	got := rep.Findings[0]
	if got.Priority == "" {
		t.Error("finding has no priority outcome")
	}
	if !strings.Contains(got.PriorityRationale, "policy default@3") {
		t.Errorf("rationale = %q, want it to name the policy", got.PriorityRationale)
	}

	var buf strings.Builder
	if err := NewCoreReporter().Render(ctx, &buf, rep, FormatMarkdown, ProfileTechnical); err != nil {
		t.Fatalf("Render: %v", err)
	}
	md := buf.String()
	if !strings.Contains(md, "| Priority |") {
		t.Error("rendered report has no Priority row")
	}
	if !strings.Contains(md, "**Priority.**") {
		t.Error("rendered report has no priority rationale line")
	}

	// A retest report gives the baseline's findings their stored decisions too.
	if _, err := engStore.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatalf("Finish baseline: %v", err)
	}
	cur, err := engStore.Start(ctx, pgdb.Engagement{Name: "prio-report-retest", Target: "prio-report.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start retest: %v", err)
	}
	rt, err := b.BuildRetest(ctx, eng.ID, cur.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatalf("BuildRetest: %v", err)
	}
	if len(rt.Findings) != 1 || rt.Findings[0].ID != fid || rt.Findings[0].Priority != got.Priority {
		t.Errorf("retest findings = %+v, want the baseline finding with its stored decision %q", rt.Findings, got.Priority)
	}
}
