package report

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attck/grid"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/scheduler"
)

// The detection profile reports coverage, verdicts, latency, the gaps and the
// latest validation run, and nothing of the findings.
func TestDetectionProfile(t *testing.T) {
	pool := newReportTestPool(t)
	ctx := context.Background()
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "report-detection", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "secret finding", Severity: "high", Fingerprint: "fp-det"}); err != nil {
		t.Fatal(err)
	}
	campaign := pgdb.NewCampaignTechniques(pool)
	if _, err := campaign.Add(ctx, eng.ID, []string{"T1053.003", "T1547.001"}, "plan", "operator"); err != nil {
		t.Fatal(err)
	}
	observations := pgdb.NewTechniqueObservations(pool)
	detections := pgdb.NewDetectionResults(pool)
	start := time.Now().Add(-time.Minute).UTC()
	obs, err := observations.Upsert(ctx, pgdb.ObserveInput{EngagementID: eng.ID, Kind: pgdb.ObservationKindBeaconTest, RefID: 1,
		ATTCKTechniqueID: "T1053.003", Asset: "box-a", StartedAt: start})
	if err != nil {
		t.Fatal(err)
	}
	seen := start.Add(4 * time.Second)
	if _, err := detections.Record(ctx, pgdb.RecordDetectionInput{EngagementID: eng.ID, ObservationID: obs.ID, AttemptExecutedAt: start,
		ATTCKTechniqueID: "T1053.003", Source: "manual", Verdict: "detected", QueryStatus: "answered", AlertRef: "a-1", ObservedAt: &seen}); err != nil {
		t.Fatal(err)
	}
	jobs := pgdb.NewScheduledJobs(pool)
	job, err := jobs.Create(ctx, pgdb.ScheduledJob{Name: "v", Kind: pgdb.JobKindValidation, Cron: "@yearly", EngagementID: &eng.ID, Spec: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	jobRun, err := pgdb.NewJobRuns(pool).Start(ctx, job.ID, &eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	vruns := pgdb.NewValidationRuns(pool)
	run, _ := vruns.StartRun(ctx, jobRun, eng.ID)
	_ = vruns.RecordResult(ctx, pgdb.ValidationResult{RunID: run, TechniqueID: "linux-cron-beacon", Box: "box-a", Verdict: "detected"})
	_ = vruns.FinishRun(ctx, run, pgdb.ValidationStatusOK)

	b := NewBuilder(engs, pgdb.NewToolRuns(pool), pgdb.NewAuthorizations(pool))
	if rep, err := b.Build(ctx, eng.ID, BuildOptions{}); err != nil || rep.Detection != nil {
		t.Fatalf("without detection sources = %+v (%v), want no section", rep.Detection, err)
	}
	b.SetDetection(DetectionSources{Grid: grid.Stores{Campaign: campaign, Detections: detections, Observations: observations, Findings: engs},
		Validations: vruns, Jobs: jobs})
	rep, err := b.Build(ctx, eng.ID, BuildOptions{})
	if err != nil {
		t.Fatal(err)
	}
	d := rep.Detection
	if d == nil || d.Verdicts["detected"] != 1 || d.MedianLatencyMS == nil || *d.MedianLatencyMS != 4000 ||
		len(d.Gaps) != 1 || d.Gaps[0].Technique != "T1547.001" || len(d.Validation) != 1 {
		t.Fatalf("detection = %+v", d)
	}

	var md bytes.Buffer
	if err := NewCoreReporter().Render(ctx, &md, rep, FormatMarkdown, ProfileDetection); err != nil {
		t.Fatal(err)
	}
	out := md.String()
	for _, want := range []string{"## Detection summary", "Median time to detect: **4.0 s**", "## ATT&CK coverage",
		"| T1053.003 |", "beacon_test", "## Gaps", "**T1547.001**", "planned, not yet exercised", "## Continuous validation", "| linux-cron-beacon | box-a | detected |"} {
		if !strings.Contains(out, want) {
			t.Errorf("detection markdown lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "secret finding") {
		t.Error("the detection profile must not carry findings")
	}
	if view, err := ForProfile(rep, ProfileDetection); err != nil || len(view.Findings) != 0 || view.Detection == nil {
		t.Errorf("detection JSON view = %+v (%v)", view, err)
	}

	if _, err := pool.Exec(ctx, `DROP TABLE harness.validation_results`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.buildDetection(ctx, eng.ID); err == nil {
		t.Error("unreadable validation history was ignored")
	}
	pool.Close()
	if _, err := b.buildDetection(ctx, eng.ID); err == nil {
		t.Error("unreadable verdicts were ignored")
	}
	b.SetDetection(DetectionSources{Validations: vruns, Jobs: jobs})
	if _, err := b.buildDetection(ctx, eng.ID); err == nil {
		t.Error("unreadable validation jobs were ignored")
	}
}

func TestDetectionSectionsWithoutData(t *testing.T) {
	t.Parallel()
	var b strings.Builder
	empty := Report{}
	for _, w := range []section{writeDetectionSummary, writeCoverage, writeDetectionGaps, writeValidation} {
		w(&b, empty)
	}
	if !strings.Contains(b.String(), "No detection data") || strings.Contains(b.String(), "Continuous validation") {
		t.Errorf("empty detection sections = %q", b.String())
	}
	b.Reset()
	writeValidation(&b, Report{Detection: &DetectionSummary{Validation: []scheduler.ValidationHistory{{JobID: 3},
		{JobID: 4, Regressions: 1, Runs: []scheduler.ValidationRunResults{{}}}}}})
	writeDetectionGaps(&b, Report{Detection: &DetectionSummary{Gaps: []DetectionGap{{Technique: "T1046", State: grid.StateMissed}}}})
	if !strings.Contains(b.String(), "No runs yet") || !strings.Contains(b.String(), "1 detection(s) regressed") || !strings.Contains(b.String(), "exercised, not detected") {
		t.Errorf("sections = %q", b.String())
	}
}
