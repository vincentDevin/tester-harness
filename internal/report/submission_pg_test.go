package report

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/bounty"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// A report built for one finding carries its submission: the asset as the
// program names it, the rating from its rubric, the steps from the linked
// tool run, and the earlier finding with the same fingerprint.
func TestBuildSubmission(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	runs, auths := pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool)

	doc := `{"format": "tester-harness-program", "version": 1, "program": {"name": "Example Corp", "platform": "example",
		"in_scope": [{"type": "wildcard", "value": "*.example.com", "max_severity": "high"}],
		"out_of_scope": [{"type": "domain", "value": "help.example.com"}],
		"rubric": {"critical": "full compromise", "high": "data exposure"}}}`
	_, scope, err := bounty.Import(bounty.FormatNeutral, strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	auth, _, err := auths.Create(ctx, pgdb.CreateAuthorizationInput{Title: "program", ClientName: "Example Corp",
		Document: []byte(doc), AttestedBy: "op", Scope: &scope, ProgramFormat: bounty.FormatNeutral})
	if err != nil {
		t.Fatal(err)
	}
	start := func(name string) pgdb.Engagement {
		t.Helper()
		e, err := engs.Start(ctx, pgdb.Engagement{Name: name, Target: "upload.example.com", Scope: []byte(`{"hostnames": ["upload.example.com"]}`)})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	record := func(e pgdb.Engagement, fp, target string) int64 {
		t.Helper()
		id, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: e.ID, TargetID: e.TargetID, Title: fp,
			Severity: "CRITICAL", Fingerprint: fp, Evidence: map[string]any{"target": target, "proof": "returns uid=33", "impact": "runs commands"}})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	var earlier []EarlierFinding
	for _, name := range []string{"q0", "q1"} {
		e := start(name)
		earlier = append(earlier, EarlierFinding{ID: record(e, "fp-rce", "https://upload.example.com/upload"), EngagementID: e.ID, Status: "open"})
		if _, err := engs.Finish(ctx, e.ID, "complete", nil); err != nil {
			t.Fatal(err)
		}
	}
	cur := start("q2")
	if _, _, err := engs.SetAuthorization(ctx, cur.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	rce := record(cur, "fp-rce", "https://upload.example.com/upload")
	help := record(cur, "fp-help", "help.example.com")
	run, err := runs.Record(ctx, pgdb.RecordToolRunInput{EngagementID: cur.ID, ToolName: "nuclei",
		Args: map[string]any{"target": "https://upload.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runs.LinkFindingToRuns(ctx, rce, []int64{run}); err != nil {
		t.Fatal(err)
	}

	b := NewBuilder(engs, runs, auths)
	rep, err := b.Build(ctx, cur.ID, BuildOptions{FindingID: rce, ProgramSeverity: "High"})
	if err != nil {
		t.Fatal(err)
	}
	s := rep.Submission
	if s == nil || s.Program != "Example Corp" || s.Platform != "example" || s.Asset == nil || s.Asset.Value != "*.example.com" ||
		s.OutOfScope != nil || s.Severity != "high" || !strings.Contains(s.SeverityBasis, "data exposure") {
		t.Fatalf("submission = %+v", s)
	}
	if len(s.Steps) != 1 || !strings.Contains(s.Steps[0], "Run `nuclei` with `{\"target\":\"https://upload.example.com\"}`") {
		t.Errorf("steps = %q, want the linked tool run with its arguments", s.Steps)
	}
	if !slices.Equal(s.Earlier, earlier) {
		t.Errorf("earlier = %+v, want %+v", s.Earlier, earlier)
	}
	var md strings.Builder
	if err := NewCoreReporter().Render(ctx, &md, rep, FormatMarkdown, ProfileBounty); err != nil ||
		!strings.Contains(md.String(), "**Proof.** returns uid=33") || !strings.Contains(md.String(), "## Impact\n\nruns commands") ||
		!strings.Contains(md.String(), "max severity high") {
		t.Errorf("bounty render = %v:\n%s", err, md.String())
	}

	if rep, err := b.Build(ctx, cur.ID, BuildOptions{FindingID: help}); err != nil || rep.Submission.OutOfScope == nil ||
		rep.Submission.OutOfScope.Value != "help.example.com" {
		t.Errorf("an excluded target: submission = %+v, %v", rep.Submission, err)
	}
	for _, c := range []struct {
		opts BuildOptions
		want error
	}{
		{BuildOptions{FindingID: earlier[0].ID}, pgdb.ErrNotFound},
		{BuildOptions{ProgramSeverity: "high"}, ErrProgramSeverity},
		{BuildOptions{FindingID: rce, ProgramSeverity: "p1"}, ErrProgramSeverity},
	} {
		if _, err := b.Build(ctx, cur.ID, c.opts); !errors.Is(err, c.want) {
			t.Errorf("Build(%+v) = %v, want %v", c.opts, err, c.want)
		}
	}

	pool.Close()
	opts := BuildOptions{FindingID: rce}
	if _, err := b.buildSubmission(ctx, cur, nil, rep, opts); err == nil {
		t.Error("tool runs that cannot be read were ignored")
	}
	if _, err := NewBuilder(engs, nil, auths).buildSubmission(ctx, cur, nil, rep, opts); err == nil {
		t.Error("earlier findings that cannot be read were ignored")
	}
}
