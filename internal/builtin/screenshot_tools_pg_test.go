package builtin

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sandbox"
)

// A screenshot attached to a finding is indexed as evidence the finding
// cites, under an RoE whose signed evidence clause turns screenshots on.
func TestCaptureScreenshotIndexesTheFinding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := covAPool(t)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "shots", Target: "app.example.org", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	if _, err := roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"schema_version": 2, "scope": {"hostnames": ["app.example.org"]}, "evidence": {"screenshots": true}}`), "", "op"); err != nil {
		t.Fatal(err)
	}
	if _, err := roes.Sign(ctx, pgdb.SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}); err != nil {
		t.Fatal(err)
	}
	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Login over HTTP", Severity: "LOW", Fingerprint: "fp-shot"})
	if err != nil {
		t.Fatal(err)
	}
	signed, err := engs.Get(ctx, eng.ID)
	if err != nil {
		t.Fatal(err)
	}
	bound, err := sandbox.BindEngagement(ctx, signed.ID, signed.TargetIDString(), signed.Target, signed.Scope, signed.BindState())
	if err != nil {
		t.Fatal(err)
	}

	f := newScreenshotFixture(t)
	f.d.findings, f.d.roes, f.d.index = engs, roes, pgdb.NewEvidenceIndex(pool)
	res := f.d.capture(bound, map[string]any{"url": "https://app.example.org/login", "finding_id": float64(fid)})
	if res.IsError {
		t.Fatalf("capture: %s", resultText(res))
	}
	var kind, table, refID, basis, media string
	if err := pool.QueryRow(ctx, `SELECT r.kind, r.ref_table, r.ref_id, r.basis, b.media_type
		FROM harness.evidence_refs r JOIN harness.evidence_blobs b USING (sha256) WHERE r.engagement_id = $1`, eng.ID).
		Scan(&kind, &table, &refID, &basis, &media); err != nil {
		t.Fatal(err)
	}
	if kind != "screenshot" || table != "vulnerabilities" || refID != strconv.FormatInt(fid, 10) || basis != "cited" || media != "image/png" {
		t.Errorf("indexed %s %s %s %s %s", kind, table, refID, basis, media)
	}
}
