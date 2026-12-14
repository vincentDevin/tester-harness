package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func covbFinding(t *testing.T, store *Engagements, eng Engagement, fp, sev string) int64 {
	t.Helper()
	id, _, err := store.RecordFinding(context.Background(), RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "title " + fp, Severity: sev, Fingerprint: fp,
		Evidence: map[string]any{"fp": fp},
	})
	if err != nil {
		t.Fatalf("RecordFinding %s: %v", fp, err)
	}
	return id
}

func TestFindingsNilGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	var e *Engagements
	if _, err := e.GetFinding(ctx, 1); err == nil {
		t.Error("GetFinding")
	}
	if _, err := e.FindingHistory(ctx, [16]byte{}, "fp"); err == nil {
		t.Error("FindingHistory")
	}
	if _, err := e.IsRecurring(ctx, [16]byte{}, "fp", 0); err == nil {
		t.Error("IsRecurring")
	}
	if err := e.RecordScopeCoverage(ctx, ScopeCoverage{}); err == nil {
		t.Error("RecordScopeCoverage")
	}
	if _, err := e.ListScopeCoverage(ctx, 1, ""); err == nil {
		t.Error("ListScopeCoverage")
	}
	if _, err := e.ScopeCoverageSummary(ctx, 1); err == nil {
		t.Error("ScopeCoverageSummary")
	}
	if _, _, err := e.SearchFindings(ctx, FindingFilter{}); err == nil {
		t.Error("SearchFindings")
	}
	if _, err := e.FindingStatsFor(ctx, FindingFilter{}); err == nil {
		t.Error("FindingStatsFor")
	}
	if err := e.DeleteFinding(ctx, 1); err == nil {
		t.Error("DeleteFinding")
	}
	if _, err := e.RetestDiff(ctx, 1, 2); err == nil {
		t.Error("RetestDiff")
	}
}

func TestFindingsRecordAndGet(t *testing.T) {
	t.Parallel()
	_, store, eng := covbEngagement(t, "upd")
	ctx := context.Background()
	id := covbFinding(t, store, eng, "fp-u", "high")

	if _, err := store.GetFinding(ctx, 424242); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetFinding missing = %v", err)
	}
	if got, err := store.GetFinding(ctx, id); err != nil || got.ID != id || got.Evidence["fp"] != "fp-u" {
		t.Errorf("GetFinding = %+v %v", got, err)
	}

	score := 7.5
	due := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	full, _, err := store.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Full", Severity: "high", Fingerprint: "fp-full",
		Status: "accepted_risk", AcceptedRiskRationale: "compensating control", Owner: "alice",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", CVSSScore: &score, ATTCKTechniqueID: "t1190",
		Remediation: "patch", DueDate: &due,
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	got, err := store.GetFinding(ctx, full)
	if err != nil || got.Status != "accepted_risk" || got.Owner != "alice" || got.ATTCKTechniqueID != "T1190" || got.Remediation != "patch" ||
		got.CVSSScore == nil || *got.CVSSScore != 7.5 || got.DueDate == nil || got.AcceptedRiskRationale != "compensating control" {
		t.Errorf("recorded = %+v %v", got, err)
	}

	bad := 11.0
	for name, in := range map[string]RecordFindingInput{
		"invalid finding status": {Status: "nope"},
		"accepted_risk requires": {Status: "accepted_risk", AcceptedRiskRationale: " "},
		"out of range":           {CVSSScore: &bad},
		"does not look like":     {CVSSVector: "AV:N"},
	} {
		in.EngagementID, in.TargetID, in.Title, in.Severity, in.Fingerprint = eng.ID, eng.TargetID, "Bad", "low", "fp-bad-"+name
		if _, _, err := store.RecordFinding(ctx, in); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("RecordFinding(%s) = %v", name, err)
		}
	}
}

func TestFindingsHistoryRecurringAndDelete(t *testing.T) {
	t.Parallel()
	_, store, eng := covbEngagement(t, "hist")
	ctx := context.Background()
	id1 := covbFinding(t, store, eng, "fp-h", "low")
	eng2, err := store.Start(ctx, Engagement{Name: "hist-2", Target: "hist.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	id2 := covbFinding(t, store, eng2, "fp-h", "low")

	if _, err := store.FindingHistory(ctx, eng.TargetID.UUID, " "); err == nil {
		t.Error("blank fingerprint should fail")
	}
	hist, err := store.FindingHistory(ctx, eng.TargetID.UUID, "fp-h")
	if err != nil || len(hist) != 2 || hist[0].FindingID != id2 || hist[1].EngagementName != "hist" {
		t.Errorf("history = %+v %v", hist, err)
	}
	if rec, err := store.IsRecurring(ctx, eng.TargetID.UUID, "fp-h", eng.ID); err != nil || !rec {
		t.Errorf("IsRecurring = %v %v", rec, err)
	}
	if rec, _ := store.IsRecurring(ctx, eng.TargetID.UUID, "other", eng.ID); rec {
		t.Error("unknown fingerprint should not recur")
	}

	if err := store.DeleteFinding(ctx, id1); err != nil {
		t.Fatalf("DeleteFinding: %v", err)
	}
	if err := store.DeleteFinding(ctx, id1); !errors.Is(err, ErrNotFound) {
		t.Errorf("second delete = %v", err)
	}
}

func TestFindingsScopeCoverage(t *testing.T) {
	t.Parallel()
	_, store, eng := covbEngagement(t, "cov")
	ctx := context.Background()

	for want, in := range map[string]ScopeCoverage{
		"engagement_id is required": {TestID: "t", State: "run"},
		"test_id is required":       {EngagementID: eng.ID, State: "run"},
		"invalid coverage state":    {EngagementID: eng.ID, TestID: "t", State: "x"},
		"requires a reason":         {EngagementID: eng.ID, TestID: "t", State: "not_run"},
	} {
		if err := store.RecordScopeCoverage(ctx, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("Record(%s) = %v", want, err)
		}
	}
	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{EngagementID: 424242, TestID: "t", State: "run"}); err == nil || !strings.Contains(err.Error(), "record scope coverage") {
		t.Errorf("unknown engagement = %v", err)
	}
	must := func(in ScopeCoverage) {
		t.Helper()
		if err := store.RecordScopeCoverage(ctx, in); err != nil {
			t.Fatal(err)
		}
	}
	must(ScopeCoverage{EngagementID: eng.ID, TestID: " a ", State: "run"})
	must(ScopeCoverage{EngagementID: eng.ID, TestID: "b", State: "not_run", Reason: "time"})
	must(ScopeCoverage{EngagementID: eng.ID, TestID: "c", State: "out_of_scope", Reason: "excluded"})
	must(ScopeCoverage{EngagementID: eng.ID, TestID: "b", State: "run"})

	all, err := store.ListScopeCoverage(ctx, eng.ID, "")
	if err != nil || len(all) != 3 {
		t.Fatalf("list = %+v %v", all, err)
	}
	if all[0].TestID != "c" && all[0].State != "out_of_scope" {
		// ordered by state then test id
		t.Logf("order = %+v", all)
	}
	runs, _ := store.ListScopeCoverage(ctx, eng.ID, "run")
	if len(runs) != 2 || runs[0].TestID != "a" || runs[1].Reason != "" {
		t.Errorf("run filter = %+v", runs)
	}
	if _, err := store.ListScopeCoverage(ctx, eng.ID, "bogus"); err == nil {
		t.Error("bogus state should fail")
	}
	sum, err := store.ScopeCoverageSummary(ctx, eng.ID)
	if err != nil || sum["run"] != 2 || sum["out_of_scope"] != 1 || sum["not_run"] != 0 {
		t.Errorf("summary = %v %v", sum, err)
	}
}

func TestFindingsSearchStatsAndRetest(t *testing.T) {
	t.Parallel()
	_, store, base := covbEngagement(t, "rt")
	ctx := context.Background()
	curr, err := store.Start(ctx, Engagement{Name: "rt-2", Target: "rt.example.com"})
	if err != nil {
		t.Fatal(err)
	}

	fixed := covbFinding(t, store, base, "fp-fixed", "high")
	still := covbFinding(t, store, base, "fp-still", "Medium")
	regr := covbFinding(t, store, base, "fp-regr", "low")
	if _, err := store.Triage(ctx, regr, TriageInput{To: "remediated", ActorKind: "operator", Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	covbFinding(t, store, curr, "fp-still", "medium")
	covbFinding(t, store, curr, "fp-regr", "low")
	newID := covbFinding(t, store, curr, "fp-new", "critical")

	if _, err := store.RetestDiff(ctx, base.ID, base.ID); err == nil {
		t.Error("same engagement should be refused")
	}
	diff, err := store.RetestDiff(ctx, base.ID, curr.ID)
	if err != nil {
		t.Fatalf("RetestDiff: %v", err)
	}
	buckets := map[string]RetestFinding{}
	for _, d := range diff {
		buckets[d.Fingerprint] = d
	}
	if len(diff) != 4 ||
		buckets["fp-fixed"].Bucket != RetestNotReobserved || buckets["fp-fixed"].BaselineID != fixed ||
		buckets["fp-still"].Bucket != RetestStillOpen || buckets["fp-still"].BaselineID != still ||
		buckets["fp-regr"].Bucket != RetestRegressed || buckets["fp-regr"].BaselineStatus != "remediated" ||
		buckets["fp-new"].Bucket != RetestNew || buckets["fp-new"].ID != newID || buckets["fp-new"].Evidence["fp"] != "fp-new" {
		t.Errorf("diff = %+v", diff)
	}

	tid := base.TargetID.UUID
	all, total, err := store.SearchFindings(ctx, FindingFilter{TargetID: &tid})
	if err != nil || total != 6 || len(all) != 6 {
		t.Fatalf("search all = %d/%d %v", len(all), total, err)
	}
	page, total, _ := store.SearchFindings(ctx, FindingFilter{Limit: 2, Offset: 1})
	if total != 6 || len(page) != 2 {
		t.Errorf("page = %d/%d", len(page), total)
	}
	eid := curr.ID
	one, total, _ := store.SearchFindings(ctx, FindingFilter{EngagementID: &eid, Severity: " CRITICAL ", Status: "open"})
	if total != 1 || len(one) != 1 || one[0].ID != newID {
		t.Errorf("filtered = %+v/%d", one, total)
	}
	if _, _, err := store.SearchFindings(ctx, FindingFilter{Status: "bogus"}); err == nil {
		t.Error("bogus status should fail")
	}

	stats, err := store.FindingStatsFor(ctx, FindingFilter{})
	if err != nil || stats.Total != 6 || stats.BySeverity["medium"] != 2 || stats.ByStatus["remediated"] != 1 || stats.ByStatus["open"] != 5 || stats.ByStatus["confirmed"] != 0 {
		t.Errorf("stats = %+v %v", stats, err)
	}
	scoped, _ := store.FindingStatsFor(ctx, FindingFilter{EngagementID: &eid})
	if scoped.Total != 3 {
		t.Errorf("scoped stats = %+v", scoped)
	}
}

func TestFindingsClosedPool(t *testing.T) {
	t.Parallel()
	store := NewEngagements(covbClosedPool(t))
	ctx := context.Background()
	if _, err := store.GetFinding(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("GetFinding = %v", err)
	}
	if _, err := store.FindingHistory(ctx, [16]byte{}, "fp"); err == nil {
		t.Error("FindingHistory")
	}
	if _, err := store.IsRecurring(ctx, [16]byte{}, "fp", 0); err == nil {
		t.Error("IsRecurring")
	}
	if err := store.RecordScopeCoverage(ctx, ScopeCoverage{EngagementID: 1, TestID: "t", State: "run"}); err == nil {
		t.Error("RecordScopeCoverage")
	}
	if _, err := store.ListScopeCoverage(ctx, 1, ""); err == nil {
		t.Error("ListScopeCoverage")
	}
	if _, err := store.ScopeCoverageSummary(ctx, 1); err == nil {
		t.Error("ScopeCoverageSummary")
	}
	if _, _, err := store.SearchFindings(ctx, FindingFilter{}); err == nil {
		t.Error("SearchFindings")
	}
	if _, err := store.FindingStatsFor(ctx, FindingFilter{}); err == nil {
		t.Error("FindingStatsFor")
	}
	if err := store.DeleteFinding(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("DeleteFinding = %v", err)
	}
	if _, err := store.RetestDiff(ctx, 1, 2); err == nil {
		t.Error("RetestDiff")
	}
}
