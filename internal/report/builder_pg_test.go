package report

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/findings"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// newReportTestPool mirrors the postgres package's harness: a fresh migrated
// schema per test. zap.NewNop rather than nil — the migration runner logs, and
// a nil logger panics.
func newReportTestPool(t *testing.T) *pgdb.Pool {
	t.Helper()
	dsn := pgtest.Acquire(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// TestBuildFromRealEngagement is the end-to-end proof that a report assembles
// itself from stored data: an engagement with findings, an automatically-linked
// evidence chain (A3) and recorded scope coverage renders with zero operator
// interaction.
func TestBuildFromRealEngagement(t *testing.T) {
	pool := newReportTestPool(t)

	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	runsStore := pgdb.NewToolRuns(pool)
	ctx := context.Background()

	eng, err := engStore.Start(ctx, pgdb.Engagement{
		Name:   "a4-report",
		Target: "report.example.com",
		RoleID: "web-pentest",
		Scope:  []byte(`{"hostnames":["report.example.com","api.report.example.com"],"cidrs":["10.0.0.0/24"]}`),
	})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}

	// Two tool runs, one with stored evidence.
	runID, err := runsStore.Record(ctx, pgdb.RecordToolRunInput{
		EngagementID: eng.ID, ToolName: "nuclei",
		StdoutAddress: "sha256:" + strings.Repeat("c", 64),
		Stdout:        &pgdb.EvidenceBlob{SHA256: strings.Repeat("c", 64), Bytes: 321, MediaType: "text/plain"},
	})
	if err != nil {
		t.Fatalf("Record tool run: %v", err)
	}

	score := 9.8
	critID, _, err := engStore.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Unauthenticated RCE", Severity: "CRITICAL", Fingerprint: "fp-a4-rce",
		Status: "confirmed", EvidenceGrade: findings.GradeVerified, CVSSScore: &score, ATTCKTechniqueID: "T1190",
		Remediation: "Patch to 2.4.1.",
		Evidence:    map[string]any{"target": "api.report.example.com", "description": "Upload endpoint executes files."},
	})
	if err != nil {
		t.Fatalf("RecordFinding critical: %v", err)
	}
	lowID, _, err := engStore.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Directory listing", Severity: "LOW", Fingerprint: "fp-a4-dirlist",
	})
	if err != nil {
		t.Fatalf("RecordFinding low: %v", err)
	}
	if _, err := runsStore.LinkFindingToRuns(ctx, critID, []int64{runID}); err != nil {
		t.Fatalf("LinkFindingToRuns: %v", err)
	}

	// Scope coverage, including the negative space that makes a quiet area
	// legible as deliberate.
	for _, c := range []pgdb.ScopeCoverage{
		{EngagementID: eng.ID, TestID: "WSTG-ATHN-01", State: "run"},
		{EngagementID: eng.ID, TestID: "WSTG-BUSL-09", State: "out_of_scope", Reason: "Excluded by the RoE."},
		{EngagementID: eng.ID, TestID: "WSTG-CRYP-04", State: "not_run", Reason: "Target refused connections."},
	} {
		if err := engStore.RecordScopeCoverage(ctx, c); err != nil {
			t.Fatalf("RecordScopeCoverage(%s): %v", c.TestID, err)
		}
	}

	at := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	rep, err := NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool)).Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatalf("Build: %v", err)
	}

	if rep.Engagement.ID != eng.ID || rep.Engagement.Target != "report.example.com" {
		t.Errorf("engagement summary = %+v", rep.Engagement)
	}
	if rep.GeneratedAt != at {
		t.Errorf("GeneratedAt = %v, want the injected time", rep.GeneratedAt)
	}

	// Scope: sorted, and both halves present.
	if len(rep.Scope.Hostnames) != 2 || rep.Scope.Hostnames[0] != "api.report.example.com" {
		t.Errorf("hostnames = %v, want them sorted", rep.Scope.Hostnames)
	}
	if len(rep.Scope.OutOfScope) != 1 || !strings.Contains(rep.Scope.OutOfScope[0], "WSTG-BUSL-09") {
		t.Errorf("out-of-scope = %v", rep.Scope.OutOfScope)
	}
	if rep.Scope.NotRun["WSTG-CRYP-04"] == "" {
		t.Error("not-run coverage did not reach the report")
	}
	if _, present := rep.Scope.NotRun["WSTG-ATHN-01"]; present {
		t.Error("an executed test was listed as not-run")
	}

	// Findings: worst first, with the evidence chain attached.
	if len(rep.Findings) != 2 {
		t.Fatalf("report has %d findings, want 2", len(rep.Findings))
	}
	if rep.Findings[0].ID != critID {
		t.Errorf("first finding is %d, want the critical (%d)", rep.Findings[0].ID, critID)
	}
	crit := rep.Findings[0]
	if crit.CVSSScore != 9.8 || crit.ATTCKTechniqueID != "T1190" || crit.Status != "confirmed" || crit.EvidenceGrade != findings.GradeVerified {
		t.Errorf("critical finding lost its A1 fields: %+v", crit)
	}
	if crit.Asset != "api.report.example.com" {
		t.Errorf("asset = %q, want the evidence-recorded target", crit.Asset)
	}
	if crit.Description == "" {
		t.Error("description did not come through from the evidence blob")
	}
	if len(crit.Evidence) != 1 || crit.Evidence[0].ToolRunID != runID {
		t.Fatalf("evidence chain = %+v, want the linked run", crit.Evidence)
	}
	if crit.Evidence[0].SHA256 != strings.Repeat("c", 64) {
		t.Errorf("evidence sha = %q, want the bare digest (address prefix stripped)", crit.Evidence[0].SHA256)
	}
	if crit.Evidence[0].Tool != "nuclei" {
		t.Errorf("evidence tool = %q", crit.Evidence[0].Tool)
	}

	// The unlinked finding has an empty chain rather than a borrowed one.
	if rep.Findings[1].ID != lowID {
		t.Fatalf("second finding = %d, want %d", rep.Findings[1].ID, lowID)
	}
	if len(rep.Findings[1].Evidence) != 0 {
		t.Errorf("unlinked finding carries evidence: %+v", rep.Findings[1].Evidence)
	}

	// Building twice over unchanged data must produce an identical report, and
	// rendering it must produce identical bytes — the reproducibility claim,
	// exercised against a real database rather than a fixture.
	again, err := NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool)).Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatalf("Build (repeat): %v", err)
	}
	var first, second strings.Builder
	r := NewCoreReporter()
	if err := r.Render(ctx, &first, rep, FormatMarkdown, ProfileTechnical); err != nil {
		t.Fatalf("Render first: %v", err)
	}
	if err := r.Render(ctx, &second, again, FormatMarkdown, ProfileTechnical); err != nil {
		t.Fatalf("Render second: %v", err)
	}
	if first.String() != second.String() {
		t.Fatal("two builds of the same engagement rendered differently")
	}
	if !strings.Contains(first.String(), "No language model produced") {
		t.Error("the rendered report omits the determinism notice")
	}

	// With the evidence index, each entry carries the size it recorded.
	sized := NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool))
	sized.SetEvidenceIndex(pgdb.NewEvidenceIndex(pool))
	withSizes, err := sized.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	if ev := withSizes.Findings[0].Evidence; len(ev) != 1 || ev[0].Bytes != 321 {
		t.Errorf("evidence with the index = %+v, want the recorded 321 bytes", ev)
	}
}

// A missing engagement is a 404-shaped error, not an empty report: an empty
// report reads as "we found nothing", which is a very different claim.
func TestBuildMissingEngagementErrors(t *testing.T) {
	pool := newReportTestPool(t)
	b := NewBuilder(pgdb.NewEngagements(pool), pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	if _, err := b.Build(context.Background(), 999999, BuildOptions{}); err == nil {
		t.Fatal("Build returned a report for a nonexistent engagement")
	}
}

func TestBuildWithoutStoreErrors(t *testing.T) {
	if _, err := NewBuilder(nil, nil, nil).Build(context.Background(), 1, BuildOptions{}); err == nil {
		t.Fatal("Build succeeded with no engagements store")
	}
	var nilBuilder *Builder
	if _, err := nilBuilder.Build(context.Background(), 1, BuildOptions{}); err == nil {
		t.Fatal("Build on a nil builder did not error")
	}
}

// TestBuildRetestClassifiesFindings is the A6 acceptance: a remediation
// verification distinguishes what was fixed, what is still open, what came
// back after being signed off, and what is new.
func TestBuildRetestClassifiesFindings(t *testing.T) {
	pool := newReportTestPool(t)
	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	runsStore := pgdb.NewToolRuns(pool)
	ctx := context.Background()

	const host = "retest.example.com"
	baseline, err := engStore.Start(ctx, pgdb.Engagement{Name: "Q4 assessment", Target: host, Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start baseline: %v", err)
	}

	// Baseline findings: one that gets fixed, one left open, one signed off as
	// remediated that will turn out to still be there.
	type seed struct{ title, fp, severity, status string }
	for _, s := range []seed{
		{"Weak cipher", "fp-fixed", "MEDIUM", "open"},
		{"Directory listing", "fp-open", "LOW", "open"},
		{"SQL injection", "fp-regressed", "HIGH", "remediated"},
	} {
		if _, _, err := engStore.RecordFinding(ctx, pgdb.RecordFindingInput{
			EngagementID: baseline.ID, TargetID: baseline.TargetID,
			Title: s.title, Severity: s.severity, Fingerprint: s.fp, Status: s.status,
		}); err != nil {
			t.Fatalf("seed baseline %s: %v", s.title, err)
		}
	}
	if _, err := engStore.Finish(ctx, baseline.ID, "complete", nil); err != nil {
		t.Fatalf("Finish baseline: %v", err)
	}

	current, err := engStore.Start(ctx, pgdb.Engagement{Name: "Q1 retest", Target: host, Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start current: %v", err)
	}
	// The cipher issue is gone. The listing and the SQLi are still here, and a
	// new issue has appeared.
	for _, s := range []seed{
		{"Directory listing", "fp-open", "LOW", "open"},
		{"SQL injection", "fp-regressed", "HIGH", "open"},
		{"Exposed admin panel", "fp-new", "CRITICAL", "open"},
	} {
		if _, _, err := engStore.RecordFinding(ctx, pgdb.RecordFindingInput{
			EngagementID: current.ID, TargetID: current.TargetID,
			Title: s.title, Severity: s.severity, Fingerprint: s.fp, Status: s.status,
		}); err != nil {
			t.Fatalf("seed current %s: %v", s.title, err)
		}
	}

	at := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)
	rep, err := NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool)).BuildRetest(ctx, baseline.ID, current.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatalf("BuildRetest: %v", err)
	}
	if rep.Retest == nil {
		t.Fatal("retest summary is nil")
	}
	if rep.Retest.BaselineEngagementID != baseline.ID || rep.Retest.BaselineName != "Q4 assessment" {
		t.Errorf("baseline identification = %+v", rep.Retest)
	}
	if rep.Retest.NotReobserved != 1 || rep.Retest.StillOpen != 1 || rep.Retest.Regressed != 1 || rep.Retest.New != 1 ||
		rep.Retest.Fixed != 0 || rep.Retest.Run != nil {
		t.Fatalf("buckets = not re-observed %d / still-open %d / regressed %d / new %d / fixed %d, want 1/1/1/1/0 and no run",
			rep.Retest.NotReobserved, rep.Retest.StillOpen, rep.Retest.Regressed, rep.Retest.New, rep.Retest.Fixed)
	}

	byTitle := map[string]string{}
	for _, f := range rep.Findings {
		byTitle[f.Title] = f.RetestStatus
	}
	// The signed-off issue that is still present must NOT read as merely still
	// open — that distinction is the whole point of the report.
	if got := byTitle["SQL injection"]; got != pgdb.RetestRegressed {
		t.Errorf("SQL injection retest status = %q, want %q", got, pgdb.RetestRegressed)
	}
	if got := byTitle["Directory listing"]; got != pgdb.RetestStillOpen {
		t.Errorf("Directory listing = %q, want %q", got, pgdb.RetestStillOpen)
	}
	if got := byTitle["Exposed admin panel"]; got != pgdb.RetestNew {
		t.Errorf("Exposed admin panel = %q, want %q", got, pgdb.RetestNew)
	}
	// A finding not recorded again is carried into the report, but nothing
	// re-ran its check: it is not re-observed, never "fixed".
	if got, ok := byTitle["Weak cipher"]; !ok || got != pgdb.RetestNotReobserved {
		t.Errorf("Weak cipher = %q (present: %v), want %q", got, ok, pgdb.RetestNotReobserved)
	}
	if len(rep.Findings) != 4 {
		t.Fatalf("report has %d findings, want 4 (3 current + 1 not re-observed)", len(rep.Findings))
	}
	// Still worst-first after the baseline finding was appended.
	if rep.Findings[0].Title != "Exposed admin panel" {
		t.Errorf("first finding = %q, want the CRITICAL one", rep.Findings[0].Title)
	}

	// Reproducible, like every other report.
	again, err := NewBuilder(engStore, runsStore, pgdb.NewAuthorizations(pool)).BuildRetest(ctx, baseline.ID, current.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatalf("BuildRetest (repeat): %v", err)
	}
	var first, second strings.Builder
	r := NewCoreReporter()
	if err := r.Render(ctx, &first, rep, FormatMarkdown, ProfileTechnical); err != nil {
		t.Fatalf("Render: %v", err)
	}
	if err := r.Render(ctx, &second, again, FormatMarkdown, ProfileTechnical); err != nil {
		t.Fatalf("Render (repeat): %v", err)
	}
	if first.String() != second.String() {
		t.Fatal("two retest builds rendered differently")
	}
	if !strings.Contains(first.String(), "REGRESSED") {
		t.Error("the rendered retest does not surface the regression")
	}
	if strings.Contains(first.String(), "FIXED") || !strings.Contains(first.String(), "NOT RE-OBSERVED") {
		t.Error("a fingerprint comparison calls a finding it never re-checked fixed")
	}
}

// With a retest run, the report states what the run showed about each
// baseline finding; fingerprints add only what is new.
func TestBuildRetestStatesTheRun(t *testing.T) {
	pool := newReportTestPool(t)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	ctx := context.Background()

	const host = "run.example.com"
	baseline, err := engs.Start(ctx, pgdb.Engagement{Name: "Q4 assessment", Target: host})
	if err != nil {
		t.Fatal(err)
	}
	auth, _, err := pgdb.NewAuthorizations(pool).Create(ctx, pgdb.CreateAuthorizationInput{Title: "run", ClientName: "Example Corp",
		Document: []byte("run"), AttestedBy: "op"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engs.SetAuthorization(ctx, baseline.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	for _, s := range []struct{ title, fp, severity, status string }{
		{"Weak cipher", "fp-fixed", "MEDIUM", "open"},
		{"SQL injection", "fp-regressed", "HIGH", "remediated"},
		{"Open redirect", "fp-inconclusive", "LOW", "confirmed"},
		{"Default page", "fp-manual", "LOW", "open"},
		{"Verbose errors", "fp-unchecked", "LOW", "open"},
	} {
		id, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: baseline.ID, TargetID: baseline.TargetID,
			Title: s.title, Severity: s.severity, Fingerprint: s.fp, Status: s.status})
		if err != nil {
			t.Fatal(err)
		}
		ids[s.title] = id
	}
	retests := pgdb.NewRetestRuns(pool)
	run, _, err := retests.Open(ctx, pgdb.OpenRetest{BaselineID: baseline.ID, RequestedBy: "op",
		FindingIDs: []int64{ids["Weak cipher"], ids["SQL injection"], ids["Open redirect"], ids["Default page"], ids["Verbose errors"]},
		Document:   json.RawMessage(`{"scope": {"hostnames": ["run.example.com"]}}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := retests.Start(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	for title, res := range map[string]pgdb.RetestResult{
		"Weak cipher":   {Outcome: pgdb.RetestOutcomeFixed, Answered: true, Detail: "the target answered and the predicate no longer holds", ExecutionIDs: []string{"exec-1", "exec-2"}},
		"SQL injection": {Outcome: pgdb.RetestOutcomeRegressed, Answered: true, Detail: "the fix no longer holds"},
		"Open redirect": {Outcome: pgdb.RetestOutcomeInconclusive, Detail: "the target did not answer, so the check proves nothing"},
		"Default page":  {Outcome: pgdb.RetestOutcomeNotRetestable, Detail: "it has no recipe: retest it manually"},
	} {
		res.RunID, res.FindingID = run.ID, ids[title]
		if err := retests.Record(ctx, res); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := engs.Triage(ctx, ids["Weak cipher"], pgdb.TriageInput{To: "remediated", ActorKind: "retest", Actor: "retest:1", EngagementID: baseline.ID}); err != nil {
		t.Fatal(err)
	}
	for _, fp := range []string{"fp-new", "fp-inconclusive"} {
		if _, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: run.RetestEngagementID, TargetID: baseline.TargetID,
			Title: "Recorded in the retest " + fp, Severity: "LOW", Fingerprint: fp}); err != nil {
			t.Fatal(err)
		}
	}

	b := NewBuilder(engs, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	b.SetRetests(retests)
	rep, err := b.BuildRetest(ctx, baseline.ID, run.RetestEngagementID, BuildOptions{GeneratedAt: time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	rt := rep.Retest
	if rt.Run == nil || rt.Run.ID != run.ID || rt.Run.Status != pgdb.RetestRunning {
		t.Fatalf("run = %+v", rt.Run)
	}
	if rt.Fixed != 1 || rt.Regressed != 1 || rt.Inconclusive != 1 || rt.NotRetestable != 1 || rt.Unchecked != 1 || rt.New != 1 ||
		rt.NotReobserved != 0 || rt.StillOpen != 0 || rt.Unproven() != 3 {
		t.Fatalf("summary = %+v", rt)
	}
	byTitle := map[string]Finding{}
	for _, f := range rep.Findings {
		byTitle[f.Title] = f
	}
	fixed := byTitle["Weak cipher"]
	if fixed.RetestStatus != pgdb.RetestOutcomeFixed || fixed.FixVerifiedAt == nil || len(fixed.RetestExecutions) != 2 || fixed.RetestDetail == "" {
		t.Errorf("fixed finding = %+v", fixed)
	}
	if got := byTitle["Verbose errors"].RetestStatus; got != retestUnchecked {
		t.Errorf("a finding the run did not reach = %q", got)
	}
	if got := byTitle["Recorded in the retest fp-new"].RetestStatus; got != pgdb.RetestNew {
		t.Errorf("a new finding = %q", got)
	}
	if len(rep.Findings) != 7 {
		t.Errorf("%d findings, want the five re-checked and the two recorded in the retest", len(rep.Findings))
	}

	var out strings.Builder
	if err := NewCoreReporter().Render(ctx, &out, rep, FormatMarkdown, ProfileTechnical); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		fmt.Sprintf("Retest run #%d re-ran", run.ID), "| Retest ran | `exec-1`, `exec-2` |",
		"FIXED — verified no longer present", "NOT CHECKED", "not a clean bill",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the rendered retest lacks %q", want)
		}
	}

	if _, err := retests.Finish(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	pool.Close()
	if _, err := b.BuildRetest(ctx, baseline.ID, run.RetestEngagementID, BuildOptions{}); err == nil {
		t.Error("a retest report was built with the database gone")
	}
}

func TestBuildRetestRejectsSameEngagement(t *testing.T) {
	pool := newReportTestPool(t)
	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	ctx := context.Background()

	eng, err := engStore.Start(ctx, pgdb.Engagement{Name: "solo", Target: "solo.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	b := NewBuilder(engStore, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	if _, err := b.BuildRetest(ctx, eng.ID, eng.ID, BuildOptions{}); err == nil {
		t.Fatal("BuildRetest compared an engagement against itself")
	}
}

func TestBuildNamesTheRoE(t *testing.T) {
	t.Parallel()
	pool := newReportTestPool(t)
	ctx := context.Background()
	engStore := pgdb.NewEngagements(pool)
	engStore.SetTargets(pgdb.NewTargets(pool))
	eng, err := engStore.Start(ctx, pgdb.Engagement{Name: "roe report", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	b := NewBuilder(engStore, pgdb.NewToolRuns(pool), nil)
	b.SetRoEs(roes)

	rep, err := b.Build(ctx, eng.ID, BuildOptions{})
	if err != nil || rep.RoE != nil {
		t.Fatalf("no RoE: %+v, %v", rep.RoE, err)
	}
	if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if rep, _ = b.Build(ctx, eng.ID, BuildOptions{}); rep.RoE == nil || !rep.RoE.Drafted || rep.RoE.Current != nil {
		t.Errorf("draft only: %+v", rep.RoE)
	}
	var hashes []string
	for range 2 {
		if _, err := roes.SaveDraft(ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
			t.Fatal(err)
		}
		out, err := roes.Sign(ctx, pgdb.SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"})
		if err != nil {
			t.Fatal(err)
		}
		hashes = append(hashes, out.RoE.ContentHash)
	}
	rep, err = b.Build(ctx, eng.ID, BuildOptions{})
	if err != nil || rep.RoE == nil || rep.RoE.Current == nil || rep.RoE.Current.Version != 2 || rep.RoE.Current.ContentHash != hashes[1] ||
		len(rep.RoE.Superseded) != 1 || rep.RoE.Superseded[0].ContentHash != hashes[0] || rep.RoE.Drafted {
		t.Errorf("signed twice: %+v, %v", rep.RoE, err)
	}
}
