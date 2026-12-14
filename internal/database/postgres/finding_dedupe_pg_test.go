package postgres

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/google/uuid"
)

// Migration 0063 merges duplicate findings into the oldest of each
// (engagement, fingerprint): every reference moves to it, confirmations are
// appended, and the pair becomes unique. Replayed here over duplicates cited
// from every table that can cite a finding.
func TestFindingsDedupeMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, pool, engID, survivor := triageFinding(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scan := func(dst any, q string, args ...any) {
		t.Helper()
		if err := pool.QueryRow(ctx, q, args...).Scan(dst); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(`DROP INDEX harness.vulnerabilities_engagement_fingerprint_key`)
	exec(`UPDATE harness.vulnerabilities SET confirmations = '[{"by":"a"}]' WHERE id = $1`, survivor)
	var dup, other int64
	scan(&dup, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint, confirmations)
		SELECT engagement_id, target_id, 'SQL injection (again)', 'low', fingerprint, '[{"by":"b"}]' FROM harness.vulnerabilities WHERE id = $1 RETURNING id`, survivor)
	scan(&other, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT engagement_id, target_id, 'XSS', 'medium', 'fp-2' FROM harness.vulnerabilities WHERE id = $1 RETURNING id`, survivor)

	exec(`INSERT INTO harness.kill_chain_edges (engagement_id, from_finding_id, to_finding_id, relation) VALUES ($1, $2, $3, 'leads_to'), ($1, $2, $4, 'leads_to')`, engID, dup, survivor, other)
	var attempt int64
	scan(&attempt, `INSERT INTO harness.exploit_attempts (engagement_id, finding_id, target_asset, technique, mode, outcome) VALUES ($1, $2, 'app.example.com', 'T1190', 'dry_run', 'planned') RETURNING id`, engID, dup)
	var run int64
	scan(&run, `INSERT INTO harness.tool_runs (engagement_id, tool_name, args, finding_ids) VALUES ($1, 'nmap', '{}', ARRAY[$2::bigint, $3::bigint, $4::bigint]) RETURNING id`, engID, dup, survivor, other)
	exec(`INSERT INTO harness.finding_priority (finding_id, outcome, input_tuple, matched_rule, policy_version) VALUES ($1, 'act', '{}', 'r', 'v'), ($2, 'track', '{}', 'r', 'v')`, dup, survivor)
	exec(`INSERT INTO harness.finding_events (finding_id, engagement_id, kind, from_status, to_status, actor_kind, actor) VALUES ($1, $2, 'status_changed', 'open', 'confirmed', 'exploit', 'exploit:1')`, dup, engID)
	exec(`INSERT INTO harness.evidence_blobs (sha256) VALUES ($1)`, digest('a'))
	exec(`INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis) VALUES ($1, $2, 'tool_output', 'vulnerabilities', $3, 'recency')`, digest('a'), engID, idText(dup))

	body, err := migrationsFS.ReadFile("migrations/0063_findings_dedupe.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(body))

	var n int
	scan(&n, `SELECT count(*) FROM harness.vulnerabilities WHERE id = $1`, dup)
	if n != 0 {
		t.Fatal("the duplicate must be gone")
	}
	scan(&n, `SELECT count(*) FROM harness.kill_chain_edges WHERE engagement_id = $1`, engID)
	if n != 1 {
		t.Errorf("edges = %d, want the self-loop dropped and the other re-pointed", n)
	}
	scan(&n, `SELECT count(*) FROM harness.kill_chain_edges WHERE from_finding_id = $1 AND to_finding_id = $2`, survivor, other)
	if n != 1 {
		t.Error("the duplicate's edge must now leave from the survivor")
	}
	var fid *int64
	scan(&fid, `SELECT finding_id FROM harness.exploit_attempts WHERE id = $1`, attempt)
	if fid == nil || *fid != survivor {
		t.Errorf("attempt cites %v, want the survivor %d", fid, survivor)
	}
	var ids []int64
	scan(&ids, `SELECT finding_ids FROM harness.tool_runs WHERE id = $1`, run)
	if len(ids) != 2 || ids[0] != survivor || ids[1] != other {
		t.Errorf("tool run findings = %v, want [%d %d]", ids, survivor, other)
	}
	scan(&n, `SELECT count(*) FROM harness.finding_priority WHERE finding_id = $1`, survivor)
	if n != 1 {
		t.Errorf("survivor priority rows = %d, want its own only", n)
	}
	scan(&n, `SELECT count(*) FROM harness.finding_events WHERE finding_id = $1`, survivor)
	if n != 1 {
		t.Error("the duplicate's history must move to the survivor")
	}
	var refID string
	scan(&refID, `SELECT ref_id FROM harness.evidence_refs WHERE sha256 = $1`, digest('a'))
	if refID != idText(survivor) {
		t.Errorf("evidence ref cites %s, want the survivor", refID)
	}
	var conf []byte
	scan(&conf, `SELECT confirmations FROM harness.vulnerabilities WHERE id = $1`, survivor)
	var got []map[string]string
	if err := json.Unmarshal(conf, &got); err != nil || len(got) != 2 || got[1]["by"] != "b" {
		t.Errorf("confirmations = %s, want the duplicate's appended", conf)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT engagement_id, target_id, 'x', 'low', 'fp-1' FROM harness.vulnerabilities WHERE id = $1`, survivor); err == nil {
		t.Error("the (engagement, fingerprint) pair must now be unique")
	}
	_ = engs
}

func TestRecordFindingTwiceAddsToOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, engID, _ := triageFinding(t)
	eng, err := engs.Get(ctx, engID)
	if err != nil {
		t.Fatal(err)
	}
	in := RecordFindingInput{EngagementID: engID, TargetID: uuid.NullUUID{UUID: uuid.MustParse(eng.TargetIDString()), Valid: true},
		Title: "Open redirect", Severity: "MEDIUM", Fingerprint: "fp-redirect", Confirmations: []any{map[string]any{"by": "first"}}}
	first, err := engs.RecordFindingOutcome(ctx, in)
	if err != nil || !first.Created {
		t.Fatalf("first record = %+v %v", first, err)
	}
	in.Title, in.Confirmations = "Open redirect (seen again)", []any{map[string]any{"by": "second"}}
	again, err := engs.RecordFindingOutcome(ctx, in)
	if err != nil || again.Created || again.ID != first.ID {
		t.Fatalf("second record = %+v %v, want the same finding", again, err)
	}
	f, err := engs.GetFinding(ctx, first.ID)
	if err != nil || f.Title != "Open redirect" {
		t.Errorf("finding = %+v %v, want its title to stand", f, err)
	}
	if evs, _ := engs.FindingEvents(ctx, first.ID); len(evs) != 0 {
		t.Errorf("same severity: no history entry expected, got %+v", evs)
	}
	in.Severity = "HIGH"
	if _, err := engs.RecordFindingOutcome(ctx, in); err != nil {
		t.Fatal(err)
	}
	evs, _ := engs.FindingEvents(ctx, first.ID)
	if len(evs) != 1 || evs[0].Kind != FindingEventReRecorded || evs[0].ActorKind != FindingActorRecord {
		t.Errorf("a different severity must be noted: %+v", evs)
	}
	var nilEngs *Engagements
	if _, err := nilEngs.RecordFindingOutcome(ctx, in); err == nil {
		t.Error("nil RecordFindingOutcome")
	}
}

func idText(id int64) string { b, _ := json.Marshal(id); return string(b) }
