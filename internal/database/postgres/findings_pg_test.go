package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// seedFindingTarget starts an engagement (which find-or-creates its target) and
// returns the store plus the engagement, so each test gets an isolated fixture.
func seedFindingTarget(t *testing.T, name string) (*Engagements, Engagement) {
	t.Helper()
	pool := newTestPool(t)
	store := NewEngagements(pool)
	store.SetTargets(NewTargets(pool))

	eng, err := store.Start(context.Background(), Engagement{
		Name:   name,
		Target: name + ".example.com",
		Scope:  []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}
	return store, eng
}

func TestRecordFindingAcceptsAssessorFields(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-assessor")
	ctx := context.Background()

	score := 9.8
	due := time.Now().Add(14 * 24 * time.Hour).UTC().Truncate(24 * time.Hour)
	id, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID:     eng.ID,
		TargetID:         eng.TargetID,
		Title:            "Unauthenticated RCE",
		Severity:         "critical",
		Fingerprint:      "fp-rce-1",
		Status:           "confirmed",
		Owner:            "alice",
		CVSSVector:       "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		CVSSScore:        &score,
		ATTCKTechniqueID: "t1190", // lower-case on purpose: must normalize
		Remediation:      "Patch to 2.4.1 and restrict management port.",
		DueDate:          &due,
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	got, err := store.GetFinding(ctx, id)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.Status != "confirmed" || got.Owner != "alice" {
		t.Errorf("status/owner = %q/%q, want confirmed/alice", got.Status, got.Owner)
	}
	if got.ATTCKTechniqueID != "T1190" {
		t.Errorf("attck_technique_id = %q, want normalized T1190", got.ATTCKTechniqueID)
	}
	if got.ATTCKTechniqueName == "" {
		t.Error("ATTCKTechniqueName is empty — the catalogue lookup did not resolve")
	}
	if got.CVSSScore == nil || *got.CVSSScore != 9.8 {
		t.Errorf("cvss_score = %v, want 9.8", got.CVSSScore)
	}
	if got.DueDate == nil {
		t.Error("due_date did not round-trip")
	}
}

// Defaults must not change for callers that do not set the new fields — the
// agent's existing record path is one of them.
func TestRecordFindingDefaultsStatusToOpen(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-default")
	id, _, err := store.RecordFinding(context.Background(), RecordFindingInput{
		EngagementID: eng.ID,
		TargetID:     eng.TargetID,
		Title:        "Directory listing",
		Severity:     "low",
		Fingerprint:  "fp-dirlist",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	got, err := store.GetFinding(context.Background(), id)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.Status != "open" {
		t.Fatalf("status = %q, want open", got.Status)
	}
}

// The point of validating against the catalogue: a structurally-valid but
// invented technique ID is rejected before it can reach a report.
func TestRecordFindingRejectsInventedTechnique(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-badattck")
	_, _, err := store.RecordFinding(context.Background(), RecordFindingInput{
		EngagementID:     eng.ID,
		TargetID:         eng.TargetID,
		Title:            "Something",
		Severity:         "medium",
		Fingerprint:      "fp-bad-attck",
		ATTCKTechniqueID: "T9999",
	})
	if err == nil {
		t.Fatal("RecordFinding accepted T9999, want rejection")
	}
	if !strings.Contains(err.Error(), "not a known ATT&CK") {
		t.Errorf("error = %v, want a catalogue-miss message", err)
	}
}

func TestRecordFindingRejectsBadStatusAndScore(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-badfields")
	ctx := context.Background()
	base := RecordFindingInput{
		EngagementID: eng.ID,
		TargetID:     eng.TargetID,
		Title:        "X",
		Severity:     "low",
		Fingerprint:  "fp-x",
	}

	bad := base
	bad.Status = "wontfix"
	if _, _, err := store.RecordFinding(ctx, bad); err == nil {
		t.Error("accepted an unknown status")
	}

	over := 11.0
	bad = base
	bad.CVSSScore = &over
	if _, _, err := store.RecordFinding(ctx, bad); err == nil {
		t.Error("accepted a CVSS score above 10")
	}

	bad = base
	bad.CVSSVector = "AV:N/AC:L"
	if _, _, err := store.RecordFinding(ctx, bad); err == nil {
		t.Error("accepted a vector with no CVSS: prefix")
	}
}

// An accepted risk with no rationale is the gap an auditor flags, so it must be
// unrepresentable — on insert and on update.
func TestAcceptedRiskRequiresRationale(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-acceptrisk")
	ctx := context.Background()

	if _, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID,
		TargetID:     eng.TargetID,
		Title:        "Legacy TLS",
		Severity:     "medium",
		Fingerprint:  "fp-tls",
		Status:       "accepted_risk",
	}); err == nil {
		t.Fatal("insert accepted 'accepted_risk' with no rationale")
	}

	id, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID,
		TargetID:     eng.TargetID,
		Title:        "Legacy TLS",
		Severity:     "medium",
		Fingerprint:  "fp-tls",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	if _, err := store.Triage(ctx, id, TriageInput{To: "accepted_risk", ActorKind: "operator", Actor: "alice"}); !errors.Is(err, ErrTriageRefused) {
		t.Fatalf("accepting a risk with no reason = %v, want refused", err)
	}

	rationale := "Compensating control: mTLS at the edge; retired next quarter."
	if _, err := store.Triage(ctx, id, TriageInput{To: "accepted_risk", ActorKind: "operator", Actor: "alice", Note: rationale}); err != nil {
		t.Fatalf("accept with a reason: %v", err)
	}
	got, err := store.GetFinding(ctx, id)
	if err != nil || got.Status != "accepted_risk" || got.AcceptedRiskRationale != rationale {
		t.Fatalf("got %+v %v, want accepted_risk with the rationale stored", got, err)
	}
}

// A status move leaves the fields it does not touch alone.
func TestTriageKeepsOtherFields(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-partial")
	ctx := context.Background()

	id, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID,
		TargetID:     eng.TargetID,
		Title:        "SQLi",
		Severity:     "high",
		Fingerprint:  "fp-sqli",
		Owner:        "alice",
		Remediation:  "Parameterize the query.",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	if _, err := store.ChangeFinding(ctx, id, FindingChange{Status: "remediated", By: "bob"}); err != nil {
		t.Fatalf("ChangeFinding: %v", err)
	}
	got, err := store.GetFinding(ctx, id)
	if err != nil || got.Status != "remediated" || got.Owner != "alice" || got.Remediation != "Parameterize the query." {
		t.Fatalf("after the move = %+v %v", got, err)
	}
}

// Cross-engagement dedupe: the same issue re-found on a re-test is a second row
// (A6's diff needs the per-engagement record), and identity resolves at read
// time on (target_id, fingerprint).
func TestFindingHistoryAcrossEngagements(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	store := NewEngagements(pool)
	store.SetTargets(NewTargets(pool))
	ctx := context.Background()

	const host = "recurring.example.com"
	first, err := store.Start(ctx, Engagement{Name: "march", Target: host, Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start first: %v", err)
	}
	if _, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID: first.ID, TargetID: first.TargetID,
		Title: "Weak cipher", Severity: "medium", Fingerprint: "fp-recurring",
	}); err != nil {
		t.Fatalf("record first: %v", err)
	}

	second, err := store.Start(ctx, Engagement{Name: "june", Target: host, Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start second: %v", err)
	}
	if second.TargetID.UUID != first.TargetID.UUID {
		t.Fatalf("re-test resolved a different target (%v vs %v) — dedupe cannot work",
			second.TargetID.UUID, first.TargetID.UUID)
	}
	if _, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID: second.ID, TargetID: second.TargetID,
		Title: "Weak cipher", Severity: "medium", Fingerprint: "fp-recurring",
	}); err != nil {
		t.Fatalf("record second: %v", err)
	}

	hist, err := store.FindingHistory(ctx, first.TargetID.UUID, "fp-recurring")
	if err != nil {
		t.Fatalf("FindingHistory: %v", err)
	}
	if len(hist) != 2 {
		t.Fatalf("history has %d occurrences, want 2", len(hist))
	}
	if hist[0].EngagementID != second.ID {
		t.Errorf("history[0].engagement = %d, want the newest (%d)", hist[0].EngagementID, second.ID)
	}
	if hist[0].EngagementName == "" {
		t.Error("engagement name did not join")
	}

	recurring, err := store.IsRecurring(ctx, first.TargetID.UUID, "fp-recurring", second.ID)
	if err != nil {
		t.Fatalf("IsRecurring: %v", err)
	}
	if !recurring {
		t.Error("IsRecurring = false for a fingerprint seen in a prior engagement")
	}

	fresh, err := store.IsRecurring(ctx, first.TargetID.UUID, "fp-never-seen", second.ID)
	if err != nil {
		t.Fatalf("IsRecurring(unseen): %v", err)
	}
	if fresh {
		t.Error("IsRecurring = true for a fingerprint that appears nowhere")
	}
}

func TestScopeCoverage(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-coverage")
	ctx := context.Background()

	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{
		EngagementID: eng.ID, TestID: "WSTG-ATHN-01", State: "run",
	}); err != nil {
		t.Fatalf("record run: %v", err)
	}
	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{
		EngagementID: eng.ID, TestID: "WSTG-BUSL-09", State: "out_of_scope",
		Reason: "Excluded by the rules of engagement.",
	}); err != nil {
		t.Fatalf("record out_of_scope: %v", err)
	}

	// The reason is the whole point of a non-run row.
	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{
		EngagementID: eng.ID, TestID: "WSTG-CRYP-04", State: "not_run",
	}); err == nil {
		t.Fatal("accepted a not_run row with no reason")
	}
	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{
		EngagementID: eng.ID, TestID: "WSTG-CRYP-04", State: "not_run",
		Reason: "Target refused connections during the window.",
	}); err != nil {
		t.Fatalf("record not_run with reason: %v", err)
	}

	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{
		EngagementID: eng.ID, TestID: "X", State: "maybe", Reason: "r",
	}); err == nil {
		t.Error("accepted an unknown coverage state")
	}

	all, err := store.ListScopeCoverage(ctx, eng.ID, "")
	if err != nil {
		t.Fatalf("ListScopeCoverage: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("coverage rows = %d, want 3", len(all))
	}

	// Re-recording the same test overwrites rather than duplicating: a test that
	// starts as not_run and later executes must not leave two contradictory rows.
	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{
		EngagementID: eng.ID, TestID: "WSTG-CRYP-04", State: "run",
	}); err != nil {
		t.Fatalf("re-record as run: %v", err)
	}
	summary, err := store.ScopeCoverageSummary(ctx, eng.ID)
	if err != nil {
		t.Fatalf("ScopeCoverageSummary: %v", err)
	}
	if summary["run"] != 2 || summary["out_of_scope"] != 1 || summary["not_run"] != 0 {
		t.Fatalf("summary = %v, want run=2 out_of_scope=1 not_run=0", summary)
	}
	// Every state present even at zero, so a report can render "0 skipped".
	if _, ok := summary["not_run"]; !ok {
		t.Error("summary omitted an unused state")
	}

	only, err := store.ListScopeCoverage(ctx, eng.ID, "out_of_scope")
	if err != nil {
		t.Fatalf("ListScopeCoverage(filtered): %v", err)
	}
	if len(only) != 1 || only[0].TestID != "WSTG-BUSL-09" {
		t.Fatalf("filtered coverage = %+v, want just WSTG-BUSL-09", only)
	}
}

// TestSearchFindingsAndStats covers the query layer the unified
// /api/vulnerabilities page runs on: filtering, pagination and aggregates.
func TestSearchFindingsAndStats(t *testing.T) {
	t.Parallel()
	store, eng := seedFindingTarget(t, "a1-search")
	ctx := context.Background()

	seed := []struct {
		title, severity, status, fp string
	}{
		{"RCE", "CRITICAL", "open", "fp-1"},
		{"SQLi", "HIGH", "confirmed", "fp-2"},
		{"XSS", "HIGH", "open", "fp-3"},
		{"Banner", "INFO", "false_positive", "fp-4"},
	}
	for _, s := range seed {
		if _, _, err := store.RecordFinding(ctx, RecordFindingInput{
			EngagementID: eng.ID, TargetID: eng.TargetID,
			Title: s.title, Severity: s.severity, Status: s.status, Fingerprint: s.fp,
		}); err != nil {
			t.Fatalf("seed %s: %v", s.title, err)
		}
	}

	tid := eng.TargetID.UUID
	all, total, err := store.SearchFindings(ctx, FindingFilter{TargetID: &tid})
	if err != nil {
		t.Fatalf("SearchFindings: %v", err)
	}
	if total != 4 || len(all) != 4 {
		t.Fatalf("got %d rows / total %d, want 4/4", len(all), total)
	}

	// Severity match is case-insensitive: findings store it upper-case but a UI
	// filter sends lower-case.
	high, total, err := store.SearchFindings(ctx, FindingFilter{TargetID: &tid, Severity: "high"})
	if err != nil {
		t.Fatalf("SearchFindings(severity): %v", err)
	}
	if total != 2 || len(high) != 2 {
		t.Fatalf("severity filter got %d/%d, want 2/2", len(high), total)
	}

	open, total, err := store.SearchFindings(ctx, FindingFilter{TargetID: &tid, Status: "open"})
	if err != nil {
		t.Fatalf("SearchFindings(status): %v", err)
	}
	if total != 2 || len(open) != 2 {
		t.Fatalf("status filter got %d/%d, want 2/2", len(open), total)
	}

	if _, _, err := store.SearchFindings(ctx, FindingFilter{Status: "bogus"}); err == nil {
		t.Error("accepted an unknown status filter")
	}

	// Pagination: total is the count BEFORE limit, or the pager cannot render.
	page, total, err := store.SearchFindings(ctx, FindingFilter{TargetID: &tid, Limit: 2, Offset: 0})
	if err != nil {
		t.Fatalf("SearchFindings(paged): %v", err)
	}
	if len(page) != 2 || total != 4 {
		t.Fatalf("page got %d rows, total %d, want 2 rows / total 4", len(page), total)
	}

	stats, err := store.FindingStatsFor(ctx, FindingFilter{TargetID: &tid})
	if err != nil {
		t.Fatalf("FindingStatsFor: %v", err)
	}
	if stats.Total != 4 {
		t.Errorf("stats.Total = %d, want 4", stats.Total)
	}
	if stats.BySeverity["high"] != 2 || stats.BySeverity["critical"] != 1 {
		t.Errorf("by_severity = %v, want high=2 critical=1 (lower-cased for the UI)", stats.BySeverity)
	}
	if stats.ByStatus["open"] != 2 || stats.ByStatus["confirmed"] != 1 {
		t.Errorf("by_status = %v, want open=2 confirmed=1", stats.ByStatus)
	}
	// Unused statuses present at zero so the UI renders a stable counter set.
	if _, ok := stats.ByStatus["remediated"]; !ok {
		t.Error("by_status omitted an unused status")
	}

	// Evidence round-trips, since the page reads its prose from there.
	withEvidence, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "With prose", Severity: "LOW", Fingerprint: "fp-prose",
		Evidence: map[string]any{"target": "10.0.0.1", "proof": "curl output"},
	})
	if err != nil {
		t.Fatalf("record with evidence: %v", err)
	}
	got, err := store.GetFinding(ctx, withEvidence)
	if err != nil {
		t.Fatalf("GetFinding: %v", err)
	}
	if got.Evidence["target"] != "10.0.0.1" || got.Evidence["proof"] != "curl output" {
		t.Fatalf("evidence = %v, want the recorded prose", got.Evidence)
	}

	if err := store.DeleteFinding(ctx, withEvidence); err != nil {
		t.Fatalf("DeleteFinding: %v", err)
	}
	if err := store.DeleteFinding(ctx, withEvidence); err == nil {
		t.Error("deleting a missing finding reported success; the handler needs 404, not 200")
	}
}
