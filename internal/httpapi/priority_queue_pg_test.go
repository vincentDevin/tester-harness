package httpapi

import (
	"context"
	"net/http"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/findings"
	"tester-harness/internal/priority"
)

// The engagement's queue ranks its open findings by their stored decision,
// lists those with none apart, and only counts those set aside.
func TestEngagementPriorityRoute(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	ctx := context.Background()
	d := f.deps
	h := New(d).Handler()
	record := func(title, severity, fp, vector string) int64 {
		t.Helper()
		id, _, err := d.Engagements.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: f.eng.ID, TargetID: f.eng.TargetID,
			Title: title, Severity: severity, Fingerprint: fp, CVSSVector: vector})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	low := record("Verbose banner", "LOW", "fp-q-low", "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")
	rce := record("RCE", "CRITICAL", "fp-q-rce", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
	pending := record("Open redirect", "MEDIUM", "fp-q-pending", "")
	dismissed := record("Self-XSS", "LOW", "fp-q-dismissed", "")
	for _, id := range []int64{low, rce, dismissed} {
		if _, err := d.Priority.Recompute(ctx, id); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := d.Engagements.Triage(ctx, dismissed, pgdb.TriageInput{To: findings.FalsePositive, ActorKind: findings.ActorOperator,
		Actor: "alice", Note: "only the victim can trigger it"}); err != nil {
		t.Fatal(err)
	}

	q := mustOK[pgdb.PriorityQueue](t, h, "/api/engagements/"+f.id+"/priority")
	if q.EngagementID != f.eng.ID || q.Closed != 1 || len(q.Findings) != 2 || len(q.Unprioritized) != 1 || q.Unprioritized[0].FindingID != pending {
		t.Fatalf("queue = %+v", q)
	}
	// Within an outcome, the more severe finding comes first.
	if first, second := q.Findings[0], q.Findings[1]; first.FindingID != rce || first.Outcome.Rank() < second.Outcome.Rank() ||
		first.Rationale == "" || first.MatchedRule == "" || first.PolicyVersion == "" || first.Inputs == (priority.Inputs{}) || first.Status == "" {
		t.Errorf("ranked = %+v", q.Findings)
	}
	if n := q.Counts["act"] + q.Counts["attend"] + q.Counts["track"]; n != 2 {
		t.Errorf("counts = %v", q.Counts)
	}

	for path, want := range map[string]int{
		"/api/engagements/x/priority":      http.StatusBadRequest,
		"/api/engagements/999999/priority": http.StatusNotFound,
	} {
		if rec := get(h, path); rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
	if rec := get(New(Deps{}).Handler(), "/api/engagements/1/priority"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no Postgres = %d", rec.Code)
	}
}
