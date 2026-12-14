package builtin

import (
	"context"
	"strings"
	"testing"

	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"

	"go.uber.org/zap"
)

func priorityToolsFixture(t *testing.T) (*mcp.Server, *pgdb.Pool, *pgdb.Engagements, *pgdb.FindingPriority) {
	t.Helper()
	pool := covAPool(t)
	engs := covAEngagements(pool)
	fp := pgdb.NewFindingPriority(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerPriorityTools(priorityDeps{server: srv, engagements: engs, priority: fp, logger: zap.NewNop()})
	return srv, pool, engs, fp
}

func TestPrioritizeFindingTool(t *testing.T) {
	t.Parallel()
	srv, pool, engs, fp := priorityToolsFixture(t)
	ctx, eng := covABound(t, pool, "prio-finding", "prio-finding.example.com", `{}`)

	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID,
		TargetID:     eng.TargetID,
		Title:        "Unauthenticated RCE",
		Severity:     "high",
		Fingerprint:  "prio-fp-1",
		CVSSVector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	if _, err := fp.Recompute(ctx, fid); err != nil {
		t.Fatalf("Recompute: %v", err)
	}

	out := covAOK(t, srv, ctx, mcp.ToolPrioritizeFinding, map[string]any{"finding_id": float64(fid)})
	if s, _ := out["outcome"].(string); s == "" {
		t.Errorf("no outcome in result: %v", out)
	}
	if out["policy_version"] != "default@3" {
		t.Errorf("policy_version = %v, want default@3", out["policy_version"])
	}
	if out["matched_rule"] == nil {
		t.Errorf("no matched_rule in result: %v", out)
	}
	if r, _ := out["rationale"].(string); !strings.Contains(r, "policy default@3") {
		t.Errorf("rationale = %q, want it to name the policy", r)
	}
	if out["status"] != "open" || out["fix_verified"] != false || out["owner"] != nil || out["due_date"] != nil {
		t.Errorf("triage fields of an unassigned finding = %v", out)
	}
	owner, due := "Web team", "2030-01-31"
	if _, err := engs.ChangeFinding(ctx, fid, pgdb.FindingChange{Owner: &owner, DueDate: &due, By: "alice"}); err != nil {
		t.Fatal(err)
	}
	out = covAOK(t, srv, ctx, mcp.ToolPrioritizeFinding, map[string]any{"finding_id": float64(fid)})
	if out["owner"] != owner || out["due_date"] != due {
		t.Errorf("triage fields of an assigned finding = %v", out)
	}

	// An unknown finding is a clean error, not a panic.
	if text, isErr := covACall(t, srv, ctx, mcp.ToolPrioritizeFinding, map[string]any{"finding_id": float64(999999)}); !isErr || !strings.Contains(text, "not found") {
		t.Errorf("unknown finding = %v %q, want a not-found error", isErr, text)
	}

	// A finding with no computed priority reports that plainly.
	bare, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Info leak", Severity: "low", Fingerprint: "prio-fp-2",
	})
	if err != nil {
		t.Fatalf("RecordFinding (bare): %v", err)
	}
	none := covAOK(t, srv, ctx, mcp.ToolPrioritizeFinding, map[string]any{"finding_id": float64(bare)})
	if none["priority"] != nil || none["status"] != "open" {
		t.Errorf("unprioritized finding = %v", none)
	}
	if msg, _ := none["message"].(string); !strings.Contains(msg, "No priority") {
		t.Errorf("message = %q, want a no-priority note", msg)
	}

	// A decision made from a far-past snapshot carries its provenance and is
	// flagged stale, with the policy's thresholds alongside it.
	staleID, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Old bug CVE-2026-94001", Severity: "medium", Fingerprint: "prio-fp-3",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := pgdb.NewExploitIntel(pool).PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2026-94001", Added: "2020-01-01"}}, "2020-01-01", strings.Repeat("e", 64)); err != nil {
		t.Fatal(err)
	}
	if _, err := fp.Recompute(ctx, staleID); err != nil {
		t.Fatal(err)
	}
	staleOut := covAOK(t, srv, ctx, mcp.ToolPrioritizeFinding, map[string]any{"finding_id": float64(staleID)})
	prov, _ := staleOut["provenance"].(map[string]any)
	if prov == nil || prov["kev_as_of"] != "2020-01-01" {
		t.Errorf("provenance = %v, want the snapshot date", staleOut["provenance"])
	}
	stale, _ := staleOut["stale"].(map[string]any)
	if stale == nil || stale["kev"] != true {
		t.Errorf("stale = %v, want the KEV snapshot flagged stale", staleOut["stale"])
	}
	thresholds, _ := staleOut["exploitation_policy"].(map[string]any)
	if thresholds == nil || thresholds["epss_score"] != 0.10 || thresholds["kev_max_age_days"] != float64(7) {
		t.Errorf("exploitation_policy = %v", staleOut["exploitation_policy"])
	}
}

func TestPrioritizeEngagementTool(t *testing.T) {
	t.Parallel()
	srv, pool, engs, fp := priorityToolsFixture(t)
	ctx, eng := covABound(t, pool, "prio-eng", "prio-eng.example.com", `{}`)

	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "SQLi", Severity: "high", Fingerprint: "prio-eng-fp",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	if _, err := fp.Recompute(ctx, fid); err != nil {
		t.Fatalf("Recompute: %v", err)
	}

	out := covAOK(t, srv, ctx, mcp.ToolPrioritizeEngagement, map[string]any{"engagement_id": float64(eng.ID)})
	if _, ok := out["counts"].(map[string]any); !ok {
		t.Fatalf("no counts map: %v", out)
	}
	findings, _ := out["findings"].([]any)
	if len(findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(findings))
	}
	if first, _ := findings[0].(map[string]any); first["title"] != "SQLi" {
		t.Errorf("first finding = %v, want title SQLi", findings[0])
	}

	// With no engagement bound and no argument, the tool refuses rather than
	// listing every engagement's findings.
	if text, isErr := covACall(t, srv, context.Background(), mcp.ToolPrioritizeEngagement, map[string]any{}); !isErr || !strings.Contains(text, "needs an engagement") {
		t.Errorf("unbound prioritize_engagement = %v %q, want a refusal", isErr, text)
	}

	// A finding that is fixed or set aside leaves the queue and is counted apart.
	if out["closed"].(float64) != 0 {
		t.Errorf("closed = %v before anything was closed", out["closed"])
	}
	if _, err := engs.Triage(ctx, fid, pgdb.TriageInput{To: "false_positive", ActorKind: "operator", Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	out = covAOK(t, srv, ctx, mcp.ToolPrioritizeEngagement, map[string]any{"engagement_id": float64(eng.ID)})
	if got, _ := out["findings"].([]any); out["closed"].(float64) != 1 || len(got) != 0 {
		t.Errorf("after setting it aside: closed %v, findings %v", out["closed"], got)
	}
}
