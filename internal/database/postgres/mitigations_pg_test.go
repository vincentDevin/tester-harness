package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"tester-harness/internal/mitigation"
)

// mitigationFixture is one engagement with a confirmed finding and the lab
// rows a mitigation's gates read.
type mitigationFixture struct {
	pool       *Pool
	engagement int64
	finding    int64
}

func newMitigationFixture(t *testing.T) mitigationFixture {
	t.Helper()
	pool := newTestPool(t)
	ctx := context.Background()
	engagements := NewEngagements(pool)
	engagements.SetTargets(NewTargets(pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "mitigation", Target: "app.example.com"})
	if err != nil {
		t.Fatalf("Start = %v", err)
	}
	finding, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Login SQL injection", Severity: "High",
		CWE: "CWE-89", Fingerprint: "fp-mitigation", Status: "confirmed",
		ATTCKTechniqueID: "T1190",
		Evidence:         map[string]any{"vulnerability_type": "SQL Injection", "target": "app.example.com", "cve_id": "CVE-2026-0001"},
	})
	if err != nil {
		t.Fatalf("RecordFinding = %v", err)
	}
	return mitigationFixture{pool: pool, engagement: eng.ID, finding: finding}
}

// rule records a validated generated rule for the engagement and technique.
func (f mitigationFixture) rule(t *testing.T, technique string, validation string) int64 {
	t.Helper()
	var id int64
	err := f.pool.QueryRow(context.Background(), `
		INSERT INTO harness.generated_rules
			(engagement_id, source_kind, source_id, format, title, techniques, body, body_sha256, validation, status)
		VALUES ($1, 'finding', $2, 'sigma', 'generated', ARRAY[$3]::text[], 'title: x', 'sha', $4::jsonb, 'candidate')
		RETURNING id`, f.engagement, f.finding, technique, validation).Scan(&id)
	if err != nil {
		t.Fatalf("insert rule: %v", err)
	}
	return id
}

// adjudicate records a detection verdict for an observation of the finding's
// technique.
func (f mitigationFixture) adjudicate(t *testing.T, technique, verdict, basis string) {
	t.Helper()
	ctx := context.Background()
	var observation int64
	if err := f.pool.QueryRow(ctx, `
		INSERT INTO harness.technique_observations (engagement_id, kind, ref_id, attck_technique_id, started_at)
		VALUES ($1, 'tool_run', 1, $2, now()) RETURNING id`, f.engagement, technique).Scan(&observation); err != nil {
		t.Fatalf("insert observation: %v", err)
	}
	at := time.Now()
	in := RecordDetectionInput{
		EngagementID: f.engagement, ObservationID: observation, AttemptExecutedAt: at,
		ATTCKTechniqueID: technique, Source: "manual", Verdict: verdict, QueryStatus: "answered",
		MatchBasis: basis, AdjudicatedBy: "operator",
	}
	if verdict == "detected" {
		in.AlertRef = "alert:1"
		in.AlertCount = 1
	}
	if verdict == "missed" {
		from, to := at.Add(-time.Minute), at.Add(time.Minute)
		in.QueryWindowFrom, in.QueryWindowTo = &from, &to
	}
	if _, err := NewDetectionResults(f.pool).Record(ctx, in); err != nil {
		t.Fatalf("record verdict: %v", err)
	}
}

// retest records a finished retest of the finding with an outcome.
func (f mitigationFixture) retest(t *testing.T, outcome string) {
	t.Helper()
	ctx := context.Background()
	engagements := NewEngagements(f.pool)
	engagements.SetTargets(NewTargets(f.pool))
	retestEng, err := engagements.Start(ctx, Engagement{Name: "retest", Target: "app.example.com"})
	if err != nil {
		t.Fatalf("start retest engagement: %v", err)
	}
	var run int64
	if err := f.pool.QueryRow(ctx, `
		INSERT INTO harness.retest_runs (baseline_engagement_id, retest_engagement_id, status, started_at, finished_at)
		VALUES ($1, $2, 'finished', now(), now()) RETURNING id`, f.engagement, retestEng.ID).Scan(&run); err != nil {
		t.Fatalf("insert retest run: %v", err)
	}
	answered := outcome == "fixed"
	if _, err := f.pool.Exec(ctx, `
		INSERT INTO harness.retest_results (retest_run_id, finding_id, outcome, answered)
		VALUES ($1, $2, $3, $4)`, run, f.finding, outcome, answered); err != nil {
		t.Fatalf("insert retest result: %v", err)
	}
}

// TestProposeMitigationReachesValidatedThroughBothGates pins the whole path:
// no rule means remediation-only; a validated rule makes it both; gate 1 passes
// only on a detected marker/technique verdict; gate 2 only on a fixed retest;
// the mitigation validates only when both pass.
func TestProposeMitigationReachesValidatedThroughBothGates(t *testing.T) {
	t.Parallel()
	f := newMitigationFixture(t)
	ctx := context.Background()
	store := NewMitigations(f.pool)

	// With no generated rule, only remediation applies.
	m, err := store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatalf("Propose = %v", err)
	}
	if m.Kind != mitigation.KindRemediation || m.DetectionRuleID != 0 {
		t.Errorf("kind/rule = %q/%d, want remediation without a rule", m.Kind, m.DetectionRuleID)
	}
	if m.Gate1.State != mitigation.GateNotApplicable || m.Gate2.State != mitigation.GatePending {
		t.Errorf("gates = %+v/%+v, want not_applicable/pending", m.Gate1, m.Gate2)
	}
	if m.Status != mitigation.StatusCandidate {
		t.Errorf("status = %q, want candidate", m.Status)
	}
	if m.CVEID != "CVE-2026-0001" {
		t.Errorf("cve = %q, want the finding's cve", m.CVEID)
	}
	if m.RemediationText == "" || m.Provenance["template"] == nil {
		t.Errorf("mitigation has no template provenance: %+v", m.Provenance)
	}

	// A validated rule adds the detection half. The same finding, kind and rule
	// returns the same row.
	ruleID := f.rule(t, "T1190", `{"positive":2,"matched_positive":2,"negative":3,"matched_negative":0,"near_miss":1,"matched_near_miss":0}`)
	both, err := store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatalf("Propose with a rule = %v", err)
	}
	if both.Kind != mitigation.KindBoth || both.DetectionRuleID != ruleID {
		t.Fatalf("kind/rule = %q/%d, want both/%d", both.Kind, both.DetectionRuleID, ruleID)
	}
	if both.Gate1.State != mitigation.GatePending || both.Gate2.State != mitigation.GatePending {
		t.Errorf("gates = %+v/%+v, want both pending", both.Gate1, both.Gate2)
	}
	again, err := store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatalf("re-Propose = %v", err)
	}
	if again.ID != both.ID {
		t.Errorf("re-proposing inserted a duplicate: %d vs %d", again.ID, both.ID)
	}

	// A detection result with a marker basis passes gate 1; gate 2 still pends.
	f.adjudicate(t, "T1190", "detected", "marker")
	evaluated, err := store.Evaluate(ctx, both.ID)
	if err != nil {
		t.Fatalf("Evaluate = %v", err)
	}
	if evaluated.Gate1.State != mitigation.GatePassed || evaluated.Status != mitigation.StatusCandidate {
		t.Errorf("after detection: gate1=%q status=%q, want passed/candidate", evaluated.Gate1.State, evaluated.Status)
	}
	// A finished retest reading fixed passes gate 2 and validates it.
	f.retest(t, "fixed")
	evaluated, err = store.Evaluate(ctx, both.ID)
	if err != nil {
		t.Fatalf("Evaluate = %v", err)
	}
	if evaluated.Gate2.State != mitigation.GatePassed || evaluated.Status != mitigation.StatusValidated {
		t.Errorf("after retest: gate2=%q status=%q (%s), want passed/validated", evaluated.Gate2.State, evaluated.Status, evaluated.Gate2.Detail)
	}
}

// TestMitigationGateFailures pins the refusals: a missed verdict or a still
// vulnerable retest rejects, and a time-and-host verdict is not a detection.
func TestMitigationGateFailures(t *testing.T) {
	t.Parallel()
	f := newMitigationFixture(t)
	ctx := context.Background()
	store := NewMitigations(f.pool)
	f.rule(t, "T1190", `{"positive":1,"matched_positive":1}`)

	missed, err := store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatal(err)
	}
	f.adjudicate(t, "T1190", "missed", "")
	evaluated, err := store.Evaluate(ctx, missed.ID)
	if err != nil {
		t.Fatal(err)
	}
	if evaluated.Gate1.State != mitigation.GateFailed || evaluated.Status != mitigation.StatusRejected {
		t.Errorf("missed verdict: gate1=%q status=%q, want failed/rejected", evaluated.Gate1.State, evaluated.Status)
	}

	// A new finding, adjudicated with a time-and-host basis, fails gate 1 too.
	engagements := NewEngagements(f.pool)
	engagements.SetTargets(NewTargets(f.pool))
	eng, err := engagements.Start(ctx, Engagement{Name: "second", Target: "second.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	second, _, err := engagements.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "XSS", Severity: "medium",
		CWE: "CWE-79", Fingerprint: "fp-second", Status: "confirmed", ATTCKTechniqueID: "T1059",
		Evidence: map[string]any{"vulnerability_type": "XSS"},
	})
	if err != nil {
		t.Fatal(err)
	}
	ruleID := f.ruleFor(t, eng.ID, second, "T1059")
	_ = ruleID
	f2 := mitigationFixture{pool: f.pool, engagement: eng.ID, finding: second}
	f2.adjudicate(t, "T1059", "detected", "time_and_host")
	m2, err := store.Propose(ctx, second)
	if err != nil {
		t.Fatal(err)
	}
	evaluated, err = store.Evaluate(ctx, m2.ID)
	if err != nil {
		t.Fatal(err)
	}
	if evaluated.Gate1.State != mitigation.GateFailed {
		t.Errorf("time-and-host verdict: gate1=%q, want failed (%s)", evaluated.Gate1.State, evaluated.Gate1.Detail)
	}

	// A still-vulnerable retest fails gate 2 on a remediation-only mitigation.
	retestFix := newMitigationFixture(t)
	retestStore := NewMitigations(retestFix.pool)
	m3, err := retestStore.Propose(ctx, retestFix.finding)
	if err != nil {
		t.Fatal(err)
	}
	retestFix.retest(t, "still_vulnerable")
	evaluated, err = retestStore.Evaluate(ctx, m3.ID)
	if err != nil {
		t.Fatal(err)
	}
	if evaluated.Gate2.State != mitigation.GateFailed || evaluated.Status != mitigation.StatusRejected {
		t.Errorf("still vulnerable: gate2=%q status=%q, want failed/rejected", evaluated.Gate2.State, evaluated.Status)
	}
}

// ruleFor records a validated rule for an arbitrary engagement and finding.
func (f mitigationFixture) ruleFor(t *testing.T, engagementID, findingID int64, technique string) int64 {
	t.Helper()
	var id int64
	err := f.pool.QueryRow(context.Background(), `
		INSERT INTO harness.generated_rules
			(engagement_id, source_kind, source_id, format, title, techniques, body, body_sha256, validation, status)
		VALUES ($1, 'finding', $2, 'sigma', 'generated', ARRAY[$3]::text[], 'title: x', 'sha2',
		        '{"positive":1,"matched_positive":1}'::jsonb, 'candidate')
		RETURNING id`, engagementID, findingID, technique).Scan(&id)
	if err != nil {
		t.Fatalf("insert rule: %v", err)
	}
	return id
}

// TestMitigationRuleSelection pins that a rule for another technique and a
// rejected rule are not chosen, and that an inconclusive retest stays pending.
func TestMitigationRuleSelection(t *testing.T) {
	t.Parallel()
	f := newMitigationFixture(t)
	ctx := context.Background()
	store := NewMitigations(f.pool)

	// A rule for another technique does not qualify.
	f.rule(t, "T1059", `{"positive":1,"matched_positive":1}`)
	m, err := store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatal(err)
	}
	if m.DetectionRuleID != 0 {
		t.Errorf("rule for another technique was chosen: %d", m.DetectionRuleID)
	}

	// A rule that did not validate does not qualify either.
	f.rule(t, "T1190", `{"positive":2,"matched_positive":1}`)
	m, err = store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatal(err)
	}
	if m.DetectionRuleID != 0 {
		t.Errorf("unvalidated rule was chosen: %d", m.DetectionRuleID)
	}

	// An inconclusive retest neither passes nor fails gate 2.
	f.retest(t, "inconclusive")
	m, err = store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatal(err)
	}
	if m.Gate2.State != mitigation.GatePending || m.Status != mitigation.StatusCandidate {
		t.Errorf("inconclusive retest: gate2=%q status=%q, want pending/candidate", m.Gate2.State, m.Status)
	}
}

// TestMitigationReadAndErrors pins Get, List filters and the error surfaces.
func TestMitigationReadAndErrors(t *testing.T) {
	t.Parallel()
	f := newMitigationFixture(t)
	ctx := context.Background()
	store := NewMitigations(f.pool)
	first, err := store.Propose(ctx, f.finding)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(ctx, first.ID); err != nil {
		t.Errorf("Get = %v", err)
	}
	if _, err := store.Get(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get missing = %v, want ErrNotFound", err)
	}
	items, err := store.List(ctx, MitigationFilter{EngagementID: f.engagement})
	if err != nil || len(items) != 1 {
		t.Fatalf("List = %v, %d items", err, len(items))
	}
	if items, err := store.List(ctx, MitigationFilter{FindingID: f.finding, Status: mitigation.StatusCandidate, Limit: 1}); err != nil || len(items) != 1 {
		t.Errorf("filtered List = %v, %d items", err, len(items))
	}
	if items, err := store.List(ctx, MitigationFilter{Status: mitigation.StatusValidated}); err != nil || len(items) != 0 {
		t.Errorf("validated List = %v, %d items", err, len(items))
	}

	if _, err := store.Propose(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Propose missing finding = %v, want ErrNotFound", err)
	}
	if _, err := store.Propose(ctx, 0); err == nil {
		t.Error("Propose without a finding id = nil, want an error")
	}
	if _, err := store.Evaluate(ctx, 999999); !errors.Is(err, ErrNotFound) {
		t.Errorf("Evaluate missing = %v, want ErrNotFound", err)
	}

	var nilStore *Mitigations
	if _, err := nilStore.Propose(ctx, 1); err == nil {
		t.Error("nil Propose = nil, want an error")
	}
	if _, err := nilStore.Evaluate(ctx, 1); err == nil {
		t.Error("nil Evaluate = nil, want an error")
	}
	if _, err := nilStore.Get(ctx, 1); err == nil {
		t.Error("nil Get = nil, want an error")
	}
	if _, err := nilStore.List(ctx, MitigationFilter{}); err == nil {
		t.Error("nil List = nil, want an error")
	}
}

// TestMitigationCountsReachTheOutcomeLedger pins the loop-evidence tie-in: a
// closed engagement's ledger counts its mitigations by status.
func TestMitigationCountsReachTheOutcomeLedger(t *testing.T) {
	t.Parallel()
	f := newMitigationFixture(t)
	ctx := context.Background()
	store := NewMitigations(f.pool)
	if _, err := store.Propose(ctx, f.finding); err != nil {
		t.Fatal(err)
	}
	engagements := NewEngagements(f.pool)
	outcomes := NewEngagementOutcomes(f.pool)
	if _, _, err := engagements.FinishWithOutcome(ctx, f.engagement, "complete", nil, outcomes); err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}
	ledger, err := outcomes.Get(ctx, f.engagement)
	if err != nil {
		t.Fatalf("Get outcome = %v", err)
	}
	if ledger.Mitigations == nil || ledger.Mitigations.Candidate != 1 {
		t.Errorf("mitigations = %+v, want one candidate", ledger.Mitigations)
	}
}
