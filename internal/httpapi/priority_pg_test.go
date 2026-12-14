package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
)

func TestVulnerabilityPriorityRoute(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	ctx := context.Background()
	d := f.deps
	h := New(d).Handler()

	fid, _, err := d.Engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: f.eng.ID, TargetID: f.eng.TargetID, Title: "RCE", Severity: "HIGH",
		Fingerprint: "fp-prio-route", CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	path := "/api/vulnerabilities/" + strconv.FormatInt(fid, 10) + "/priority"

	// Before a decision exists, the route is a 404.
	if rec := get(h, path); rec.Code != http.StatusNotFound {
		t.Fatalf("priority before compute = %d: %s", rec.Code, rec.Body.String())
	}

	if _, err := d.Priority.Recompute(ctx, fid); err != nil {
		t.Fatalf("Recompute: %v", err)
	}

	got := mustOK[map[string]any](t, h, path)
	latest, _ := got["latest"].(map[string]any)
	if latest == nil {
		t.Fatalf("no latest decision: %v", got)
	}
	if latest["policy_version"] != "default@3" {
		t.Errorf("policy_version = %v, want default@3", latest["policy_version"])
	}
	if r, _ := latest["rationale"].(string); !strings.Contains(r, "policy default@3") {
		t.Errorf("rationale = %q, want it to name the policy", r)
	}
	if hist, _ := got["history"].([]any); len(hist) != 1 {
		t.Errorf("history = %v, want 1 entry", got["history"])
	}

	// A decision made from a far-past snapshot carries its provenance and is
	// flagged stale, with the policy's thresholds alongside it.
	staleID, _, err := d.Engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: f.eng.ID, TargetID: f.eng.TargetID, Title: "Old bug CVE-2026-94001", Severity: "MEDIUM",
		Fingerprint: "fp-prio-stale",
	})
	if err != nil {
		t.Fatalf("RecordFinding (stale): %v", err)
	}
	if err := pgdb.NewExploitIntel(f.pool).PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2026-94001", Added: "2020-01-01"}}, "2020-01-01", strings.Repeat("e", 64)); err != nil {
		t.Fatalf("PutKEV: %v", err)
	}
	if _, err := d.Priority.Recompute(ctx, staleID); err != nil {
		t.Fatalf("Recompute (stale): %v", err)
	}
	staleGot := mustOK[map[string]any](t, h, "/api/vulnerabilities/"+strconv.FormatInt(staleID, 10)+"/priority")
	staleLatest, _ := staleGot["latest"].(map[string]any)
	prov, _ := staleLatest["provenance"].(map[string]any)
	if prov == nil || prov["kev_as_of"] != "2020-01-01" {
		t.Errorf("provenance = %v, want the snapshot date", staleLatest["provenance"])
	}
	stale, _ := staleLatest["stale"].(map[string]any)
	if stale == nil || stale["kev"] != true {
		t.Errorf("stale = %v, want the KEV snapshot flagged stale", staleLatest["stale"])
	}
	if thresholds, _ := staleLatest["exploitation_policy"].(map[string]any); thresholds == nil || thresholds["epss_percentile"] != 0.90 {
		t.Errorf("exploitation_policy = %v", staleLatest["exploitation_policy"])
	}

	// A finding with no decision, and an unknown id, are both 404s.
	if rec := get(h, "/api/vulnerabilities/999999/priority"); rec.Code != http.StatusNotFound {
		t.Errorf("unknown finding priority = %d, want 404", rec.Code)
	}
}
