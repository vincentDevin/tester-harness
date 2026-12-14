package postgres

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

func digest(c byte) string { return strings.Repeat(string(c), 64) }

func evidenceEngagement(t *testing.T) (*Pool, int64) {
	t.Helper()
	engs, _, pool := newEngagementsStore(t)
	eng, err := engs.Start(context.Background(), Engagement{Name: "evidence", Target: "app.example.com", Scope: []byte(`{"allow_hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	return pool, eng.ID
}

type refRow struct{ kind, table, id, basis string }

func refsFor(t *testing.T, pool *Pool, sha string) []refRow {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT kind, ref_table, ref_id, basis FROM harness.evidence_refs WHERE sha256 = $1 ORDER BY ref_table, ref_id, basis`, sha)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []refRow
	for rows.Next() {
		var r refRow
		if err := rows.Scan(&r.kind, &r.table, &r.id, &r.basis); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestToolRunRecordsItsEvidence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	runs := NewToolRuns(pool)
	sha := digest('a')

	id, err := runs.Record(ctx, RecordToolRunInput{EngagementID: engID, ToolName: "nmap", StdoutAddress: "sha256:" + sha,
		Stdout: &EvidenceBlob{SHA256: sha, Bytes: 42, MediaType: "text/plain", Redacted: false}})
	if err != nil {
		t.Fatal(err)
	}
	if got := refsFor(t, pool, sha); len(got) != 1 || got[0] != (refRow{EvidenceKindToolOutput, EvidenceRefToolRuns, strconv.FormatInt(id, 10), EvidenceBasisProduced}) {
		t.Errorf("refs = %+v", got)
	}
	// A second run producing the same bytes, masked this time, marks the blob redacted.
	if _, err := runs.Record(ctx, RecordToolRunInput{EngagementID: engID, ToolName: "nmap", StdoutAddress: "sha256:" + sha,
		Stdout: &EvidenceBlob{SHA256: sha, Bytes: 42, MediaType: "text/plain", Redacted: true}}); err != nil {
		t.Fatal(err)
	}
	var bytes int64
	var mt string
	var redacted, truncated bool
	if err := pool.QueryRow(ctx, `SELECT bytes, media_type, redacted, truncated FROM harness.evidence_blobs WHERE sha256 = $1`, sha).
		Scan(&bytes, &mt, &redacted, &truncated); err != nil || bytes != 42 || mt != "text/plain" || !redacted || truncated {
		t.Errorf("blob = %d %q redacted=%v truncated=%v (%v)", bytes, mt, redacted, truncated, err)
	}
	if got := refsFor(t, pool, sha); len(got) != 2 {
		t.Errorf("each run cites the blob: %+v", got)
	}
}

func TestToolRunRollsBackWithoutItsEvidence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	if _, err := NewToolRuns(pool).Record(ctx, RecordToolRunInput{EngagementID: engID, ToolName: "nmap", StdoutAddress: "sha256:bad",
		Stdout: &EvidenceBlob{SHA256: "not-a-digest"}}); err == nil {
		t.Fatal("a reference that cannot be recorded must fail the run")
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.tool_runs WHERE engagement_id = $1`, engID).Scan(&n); err != nil || n != 0 {
		t.Errorf("the run must roll back with its evidence: %d rows (%v)", n, err)
	}
}

// Migration 0060 backfills references from the address columns that predate
// the index; it is replayed here over seeded legacy rows.
func TestEvidenceIndexBackfill(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	var fid, runID, attemptID, payloadID int64
	// The seed rows stand in for history; the authorization chain they would
	// need is not what this test is about, and this database is its own.
	if _, err := pool.Exec(ctx, `ALTER TABLE harness.exploit_attempts DROP CONSTRAINT exploit_attempts_executed_needs_authorization;
		ALTER TABLE harness.payload_artifacts DROP CONSTRAINT payload_artifacts_generated_is_authorized`); err != nil {
		t.Fatal(err)
	}
	mustScan := func(dst *int64, q string, args ...any) {
		t.Helper()
		if err := pool.QueryRow(ctx, q, args...).Scan(dst); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	mustScan(&fid, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint)
		SELECT id, target_id, 'x', 'low', 'fp' FROM harness.engagements WHERE id = $1 RETURNING id`, engID)
	mustScan(&runID, `INSERT INTO harness.tool_runs (engagement_id, tool_name, args, stdout_path, finding_ids) VALUES ($1, 'nmap', '{}', $2, ARRAY[$3::bigint]) RETURNING id`,
		engID, "sha256:"+digest('b'), fid)
	if _, err := pool.Exec(ctx, `INSERT INTO harness.tool_runs (engagement_id, tool_name, args, stdout_path) VALUES ($1, 'curl', '{}', 'not-an-address')`, engID); err != nil {
		t.Fatal(err)
	}
	mustScan(&attemptID, `INSERT INTO harness.exploit_attempts (engagement_id, target_asset, technique, mode, outcome, failure_cause, evidence_addresses, finished_at)
		VALUES ($1, 'app.example.com', 'T1190', 'executed', 'inconclusive', 'unexplained', ARRAY[$2], now()) RETURNING id`, engID, "sha256:"+digest('c'))
	mustScan(&payloadID, `INSERT INTO harness.payload_artifacts (engagement_id, target_asset, payload, format, status, plan_attempt_id, artifact_sha256, artifact_bytes)
		VALUES ($1, 'app.example.com', 'linux/x64/shell_reverse_tcp', 'elf', 'generated', $2, $3, 10) RETURNING id`, engID, attemptID, digest('d'))
	if _, err := pool.Exec(ctx, `DELETE FROM harness.evidence_refs; DELETE FROM harness.evidence_blobs`); err != nil {
		t.Fatal(err)
	}

	body, err := migrationsFS.ReadFile("migrations/0060_evidence_index.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(body)); err != nil {
		t.Fatalf("replay 0060: %v", err)
	}
	id := func(n int64) string { return strconv.FormatInt(n, 10) }
	for sha, want := range map[string][]refRow{
		digest('b'): {{"tool_output", "tool_runs", id(runID), "produced"}, {"tool_output", "vulnerabilities", id(fid), "recency"}},
		digest('c'): {{"proof", "exploit_attempts", id(attemptID), "produced"}},
		digest('d'): {{"payload", "payload_artifacts", id(payloadID), "produced"}},
	} {
		got := refsFor(t, pool, sha)
		if len(got) != len(want) {
			t.Errorf("%s…: refs = %+v, want %+v", sha[:4], got, want)
			continue
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("%s…: ref %d = %+v, want %+v", sha[:4], i, got[i], want[i])
			}
		}
	}
	var blobs int
	var bytesKnown bool
	if err := pool.QueryRow(ctx, `SELECT count(*), bool_or(bytes IS NOT NULL) FROM harness.evidence_blobs`).Scan(&blobs, &bytesKnown); err != nil || blobs != 3 || bytesKnown {
		t.Errorf("backfilled blobs = %d (sizes known: %v, %v); want 3 with unknown sizes, the malformed address skipped", blobs, bytesKnown, err)
	}
}

func TestAttemptsAndPayloadsRecordTheirEvidence(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	if _, err := pool.Exec(ctx, `ALTER TABLE harness.payload_artifacts DROP CONSTRAINT payload_artifacts_generated_is_authorized`); err != nil {
		t.Fatal(err)
	}
	attempts, payloads := NewExploitAttempts(pool), NewPayloadArtifacts(pool)

	att, err := attempts.Record(ctx, RecordAttemptInput{EngagementID: engID, TargetAsset: "app.example.com", Technique: "T1190",
		Mode: AttemptModeDryRun, Outcome: OutcomePlanned, EvidenceAddresses: []string{"sha256:" + digest('e')},
		Evidence: []EvidenceBlob{{SHA256: digest('e'), Bytes: 9, MediaType: "application/json"}}})
	if err != nil {
		t.Fatal(err)
	}
	if got := refsFor(t, pool, digest('e')); len(got) != 1 || got[0] != (refRow{EvidenceKindProof, EvidenceRefExploitAttempts, strconv.FormatInt(att.ID, 10), EvidenceBasisProduced}) {
		t.Errorf("proof refs = %+v", got)
	}
	size := int64(3)
	pay, err := payloads.Record(ctx, RecordPayloadInput{EngagementID: engID, TargetAsset: "app.example.com", Payload: "p", Format: "raw",
		Status: PayloadGenerated, PlanAttemptID: &att.ID, ArtifactSHA256: digest('f'), ArtifactBytes: &size,
		Artifact: &EvidenceBlob{SHA256: digest('f'), Bytes: 3, MediaType: "text/plain"}})
	if err != nil {
		t.Fatal(err)
	}
	if got := refsFor(t, pool, digest('f')); len(got) != 1 || got[0] != (refRow{EvidenceKindPayload, EvidenceRefPayloadArtifacts, strconv.FormatInt(pay.ID, 10), EvidenceBasisProduced}) {
		t.Errorf("payload refs = %+v", got)
	}

	// A reference that cannot be recorded takes its row with it.
	bad := []EvidenceBlob{{SHA256: "not-a-digest"}}
	if _, err := attempts.Record(ctx, RecordAttemptInput{EngagementID: engID, TargetAsset: "app.example.com", Technique: "T1190",
		Mode: AttemptModeDryRun, Outcome: OutcomePlanned, Evidence: bad}); err == nil {
		t.Error("an attempt whose evidence cannot be recorded must fail")
	}
	if _, err := payloads.Record(ctx, RecordPayloadInput{EngagementID: engID, TargetAsset: "app.example.com", Payload: "p", Format: "raw",
		Status: PayloadGenerated, PlanAttemptID: &att.ID, ArtifactSHA256: digest('9'), ArtifactBytes: &size, Artifact: &bad[0]}); err == nil {
		t.Error("a payload whose artifact cannot be recorded must fail")
	}
	var attemptsN, payloadsN int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM harness.exploit_attempts WHERE engagement_id = $1),
		(SELECT count(*) FROM harness.payload_artifacts WHERE engagement_id = $1)`, engID).Scan(&attemptsN, &payloadsN); err != nil || attemptsN != 1 || payloadsN != 1 {
		t.Errorf("failed records must roll back: %d attempts, %d payloads (%v)", attemptsN, payloadsN, err)
	}
}

func TestEvidenceIndexRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	if NewEvidenceIndex(nil) != nil {
		t.Error("no pool, no index")
	}
	var nilIndex *EvidenceIndex
	if err := nilIndex.Record(ctx, EvidenceBlob{}, EvidenceRef{}); err == nil {
		t.Error("a nil index must refuse")
	}
	ix := NewEvidenceIndex(pool)
	ref := EvidenceRef{EngagementID: engID, Kind: EvidenceKindReport, RefTable: EvidenceRefEngagements, RefID: strconv.FormatInt(engID, 10)}
	if err := ix.Record(ctx, EvidenceBlob{SHA256: digest('1'), Bytes: 5, MediaType: "text/markdown"}, ref); err != nil {
		t.Fatal(err)
	}
	if err := ix.Record(ctx, EvidenceBlob{SHA256: "bad"}, ref); err == nil {
		t.Error("a malformed digest must be refused")
	}
	if got := refsFor(t, pool, digest('1')); len(got) != 1 || got[0].kind != EvidenceKindReport {
		t.Errorf("report refs = %+v", got)
	}
	closed := NewEvidenceIndex(covbClosedPool(t))
	if err := closed.Record(ctx, EvidenceBlob{SHA256: digest('2')}, ref); err == nil {
		t.Error("a closed pool must fail")
	}
}

func TestEvidenceIndexReads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	ix := NewEvidenceIndex(pool)
	ref := EvidenceRef{EngagementID: engID, Kind: EvidenceKindReport, RefTable: EvidenceRefEngagements, RefID: strconv.FormatInt(engID, 10)}
	if err := ix.Record(ctx, EvidenceBlob{SHA256: digest('3'), Bytes: 7, MediaType: "text/markdown", Redacted: true}, ref); err != nil {
		t.Fatal(err)
	}
	// A blob recorded before the index: no size, no flags.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.evidence_blobs (sha256) VALUES ($1)`, digest('4')); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id) VALUES ($1, $2, 'tool_output', 'tool_runs', '1')`, digest('4'), engID); err != nil {
		t.Fatal(err)
	}
	// A blob nothing cites any more.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.evidence_blobs (sha256, created_at) VALUES ($1, now() - interval '2 hours')`, digest('5')); err != nil {
		t.Fatal(err)
	}

	items, err := ix.ForEngagement(ctx, engID, 0)
	if err != nil || len(items) != 2 {
		t.Fatalf("list = %+v %v", items, err)
	}
	for _, it := range items {
		switch it.SHA256 {
		case digest('3'):
			if it.Bytes == nil || *it.Bytes != 7 || it.MediaType != "text/markdown" || it.Redacted == nil || !*it.Redacted {
				t.Errorf("indexed entry = %+v", it)
			}
		case digest('4'):
			if it.Bytes != nil || it.Redacted != nil || it.MediaType != "" {
				t.Errorf("legacy entry must carry no size or flags: %+v", it)
			}
		}
	}
	if b, ok, err := ix.Cited(ctx, digest('3')); err != nil || !ok || b.Bytes != 7 || !b.Redacted {
		t.Errorf("Cited(indexed) = %+v %v %v", b, ok, err)
	}
	if b, ok, err := ix.Cited(ctx, digest('4')); err != nil || !ok || b.Bytes != 0 || b.MediaType != "" {
		t.Errorf("Cited(legacy) = %+v %v %v", b, ok, err)
	}
	if _, ok, err := ix.Cited(ctx, digest('5')); err != nil || ok {
		t.Errorf("an uncited blob must not count as cited: %v %v", ok, err)
	}
	if sizes, err := ix.Sizes(ctx, []string{digest('3'), digest('4')}); err != nil || len(sizes) != 1 || sizes[digest('3')] != 7 {
		t.Errorf("sizes = %v %v", sizes, err)
	}
	if set, err := ix.CitedSet(ctx); err != nil || len(set) != 2 {
		t.Errorf("cited set = %v %v", set, err)
	}
	if n, err := ix.ForgetUncited(ctx, time.Hour); err != nil || n != 1 {
		t.Errorf("forget uncited = %d %v, want the one old uncited blob", n, err)
	}

	var nilIx *EvidenceIndex
	if _, err := nilIx.ForEngagement(ctx, engID, 0); err == nil {
		t.Error("nil ForEngagement")
	}
	if _, _, err := nilIx.Cited(ctx, digest('3')); err == nil {
		t.Error("nil Cited")
	}
	if s, err := nilIx.Sizes(ctx, []string{digest('3')}); err != nil || len(s) != 0 {
		t.Error("nil Sizes must be empty")
	}
	if _, err := nilIx.CitedSet(ctx); err == nil {
		t.Error("nil CitedSet")
	}
	if _, err := nilIx.ForgetUncited(ctx, time.Hour); err == nil {
		t.Error("nil ForgetUncited")
	}
	closed := NewEvidenceIndex(covbClosedPool(t))
	if _, err := closed.ForEngagement(ctx, engID, 5); err == nil {
		t.Error("closed ForEngagement")
	}
	if _, _, err := closed.Cited(ctx, digest('3')); err == nil {
		t.Error("closed Cited")
	}
	if _, err := closed.Sizes(ctx, []string{digest('3')}); err == nil {
		t.Error("closed Sizes")
	}
	if _, err := closed.CitedSet(ctx); err == nil {
		t.Error("closed CitedSet")
	}
	if _, err := closed.ForgetUncited(ctx, time.Hour); err == nil {
		t.Error("closed ForgetUncited")
	}
}

// Migration 0061 marks builds recorded before it as digests of the
// generator's output; new builds record the artifact's own digest.
func TestPayloadDigestBasis(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, engID := evidenceEngagement(t)
	if _, err := pool.Exec(ctx, `ALTER TABLE harness.payload_artifacts DROP CONSTRAINT payload_artifacts_generated_is_authorized`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `ALTER TABLE harness.payload_artifacts DROP CONSTRAINT payload_artifacts_digest_basis_check`); err != nil {
		t.Fatal(err)
	}
	att, err := NewExploitAttempts(pool).Record(ctx, RecordAttemptInput{EngagementID: engID, TargetAsset: "app.example.com", Technique: "T1190", Mode: AttemptModeDryRun, Outcome: OutcomePlanned})
	if err != nil {
		t.Fatal(err)
	}
	var legacy int64
	if err := pool.QueryRow(ctx, `INSERT INTO harness.payload_artifacts (engagement_id, target_asset, payload, format, status, plan_attempt_id, artifact_sha256, artifact_bytes)
		VALUES ($1, 'app.example.com', 'p', 'elf', 'generated', $2, $3, 4) RETURNING id`, engID, att.ID, digest('7')).Scan(&legacy); err != nil {
		t.Fatal(err)
	}
	body, err := migrationsFS.ReadFile("migrations/0061_payload_digest_basis.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(body)); err != nil {
		t.Fatalf("replay 0061: %v", err)
	}
	payloads := NewPayloadArtifacts(pool)
	size := int64(4)
	built, err := payloads.Record(ctx, RecordPayloadInput{EngagementID: engID, TargetAsset: "app.example.com", Payload: "p", Format: "elf",
		Status: PayloadGenerated, PlanAttemptID: &att.ID, ArtifactSHA256: digest('8'), ArtifactBytes: &size})
	if err != nil {
		t.Fatal(err)
	}
	refused, err := payloads.Record(ctx, RecordPayloadInput{EngagementID: engID, TargetAsset: "app.example.com", Payload: "p", Format: "elf", Status: PayloadRefused})
	if err != nil {
		t.Fatal(err)
	}
	rows, err := payloads.ListForEngagement(ctx, engID, 10)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int64]string{legacy: "generator_output", built.ID: "artifact", refused.ID: ""}
	for _, r := range rows {
		if r.DigestBasis != want[r.ID] {
			t.Errorf("payload %d basis = %q, want %q", r.ID, r.DigestBasis, want[r.ID])
		}
	}
}
