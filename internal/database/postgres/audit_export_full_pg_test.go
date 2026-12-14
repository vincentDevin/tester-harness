package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/auditbundle"
	"tester-harness/internal/auditverify"
)

// A full export of a finished engagement carries its findings with their
// priority, history, evidence and tickets, its attempts, retests,
// persistence tests, hosts and asset classes, and nothing of another
// engagement's. It verifies offline and exports again byte for byte.
func TestFullExportCarriesTheRecord(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRoEFixture(t)
	eng := f.start(t, "full", EngagementInProgress)
	other := f.start(t, "other", EngagementInProgress)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	due := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	id, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Stored XSS",
		Severity: "HIGH", Fingerprint: "fp-xss", Owner: "web team", DueDate: &due, Remediation: "Encode output.",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", Evidence: map[string]any{"impact": "session theft"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: other.ID, TargetID: other.TargetID,
		Title: "another engagement's finding", Severity: "LOW", Fingerprint: "fp-other"}); err != nil {
		t.Fatal(err)
	}
	if _, err := NewFindingPriority(f.pool).Recompute(ctx, id); err != nil {
		t.Fatal(err)
	}
	if _, err := f.engs.ChangeFinding(ctx, id, FindingChange{Status: "confirmed", By: "alice", Note: "reproduced"}); err != nil {
		t.Fatal(err)
	}
	shot := []byte("a screenshot's bytes")
	sum := sha256.Sum256(shot)
	sha, pruned := hex.EncodeToString(sum[:]), strings.Repeat("e", 64)
	for _, ref := range [][2]string{{sha, "vulnerabilities"}, {pruned, "tool_runs"}} {
		exec(`INSERT INTO harness.evidence_blobs (sha256, bytes, media_type) VALUES ($1, 10, 'image/png')`, ref[0])
		exec(`INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis)
			VALUES ($1, $2, 'screenshot', $3, $4, 'cited')`, ref[0], eng.ID, ref[1], strconv.FormatInt(id, 10))
	}
	auth, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: "SOW", ClientName: "Acme", Document: []byte("%PDF signed"),
		ContentType: "application/pdf", Filename: "sow.pdf", AttestedBy: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.engs.SetAuthorization(ctx, eng.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, _, err := NewFindingTickets(f.pool).File(ctx, id, "servicedesk", "alice", func(context.Context) (string, string, error) {
		return "INC-7", "https://tickets.example.com/INC-7", nil
	}); err != nil {
		t.Fatal(err)
	}
	att, err := NewExploitAttempts(f.pool).Record(ctx, RecordAttemptInput{EngagementID: eng.ID, FindingID: &id,
		TargetAsset: "app.example.com:443", Technique: "xss/stored", Mode: AttemptModeDryRun, Outcome: OutcomePlanned})
	if err != nil {
		t.Fatal(err)
	}
	observed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := NewDetectionResults(f.pool).Record(ctx, RecordDetectionInput{EngagementID: eng.ID, ExploitAttemptID: att.ID,
		AttemptExecutedAt: observed, ATTCKTechniqueID: "T1059", Source: "wazuh", Verdict: "detected", QueryStatus: "answered",
		AlertRef: "rule:31103", AlertSeverity: "high", AlertCount: 1, ObservedAt: &observed}); err != nil {
		t.Fatal(err)
	}
	// The exchange's document is a blob the export can serve.
	exIn := RecordHTTPExchangeInput{Document: EvidenceBlob{SHA256: sha, Bytes: int64(len(shot)), MediaType: "application/vnd.harness.http-exchange+json"}}
	exIn.EngagementID, exIn.CaptureID, exIn.Method, exIn.Host, exIn.Path = eng.ID, "cap-1", "POST", "api.example.com", "/pkg.v1.Svc/Get"
	exIn.StartedAt, exIn.EvidenceSHA256, exIn.Protocol, exIn.ConnID = observed, exIn.Document.SHA256, "HTTP/2.0", "conn-7"
	if _, err := NewHTTPExchanges(f.pool).Record(ctx, exIn); err != nil {
		t.Fatal(err)
	}
	var run int64
	if err := f.pool.QueryRow(ctx, `INSERT INTO harness.retest_runs (baseline_engagement_id, retest_engagement_id, status, requested_by, finding_ids)
		VALUES ($1, $2, 'finished', 'alice', ARRAY[$3::bigint]) RETURNING id`, eng.ID, other.ID, id).Scan(&run); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO harness.retest_results (retest_run_id, finding_id, outcome, answered, detail) VALUES ($1, $2, 'fixed', true, 'no script ran')`, run, id)
	exec(`INSERT INTO harness.persistence_tests (engagement_id, box, technique_id, kind, marker, teardown_cmd, status, expires_at)
		VALUES ($1, 'sandbox-1', 'beacon/http', 'beacon', 'm-1', 'rm /tmp/m-1', 'torn_down', $2)`, eng.ID, due)
	var host int64
	if err := f.pool.QueryRow(ctx, `INSERT INTO harness.discovered_hosts (engagement_id, address, hostname, source)
		VALUES ($1, '192.0.2.10', 'app.example.com', 'nmap') RETURNING id`, eng.ID).Scan(&host); err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO harness.discovered_services (host_id, port, service, product, product_version) VALUES ($1, 443, 'https', 'nginx', '1.27.3')`, host)
	exec(`INSERT INTO harness.asset_classes (engagement_id, match, criticality, created_by) VALUES ($1, '{"hosts": ["app.example.com"]}', 'crown_jewel', 'alice')`, eng.ID)

	s := NewAuditExports(f.pool)
	key := testInstanceKey(t)
	blobs := func(want string) ([]byte, error) {
		if want == sha {
			return shot, nil
		}
		return nil, fmt.Errorf("blob %s: %w", want, fs.ErrNotExist)
	}
	opts := AuditExportOptions{Depth: auditbundle.DepthFull, Harness: "test", ExportedAt: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC), InstanceKey: key.Public,
		Blob: blobs, AuthorizationDocument: true}
	if _, _, err := s.Record(ctx, eng.ID, opts); !errors.Is(err, ErrNotFinished) {
		t.Fatalf("a full export of a running engagement = %v", err)
	}
	if _, err := f.engs.Finish(ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	export := func() []byte {
		t.Helper()
		m, members, err := s.Record(ctx, eng.ID, opts)
		if err != nil {
			t.Fatal(err)
		}
		var b bytes.Buffer
		if _, err := auditbundle.Write(&b, m, members, key); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	first := export()
	if !bytes.Equal(first, export()) {
		t.Fatal("exporting the same record again gave different bytes")
	}
	b, err := auditbundle.Read(bytes.NewReader(first), auditbundle.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if r := auditverify.Verify(b, auditverify.Options{InstanceKeyID: key.ID}); !r.OK() {
		t.Fatalf("the offline verifier refused a full export: %+v", r)
	}
	if b.Manifest.Depth != auditbundle.DepthFull {
		t.Errorf("depth = %q", b.Manifest.Depth)
	}
	for path, data := range b.Members {
		if bytes.Contains(data, []byte("another engagement's finding")) {
			t.Errorf("%s discloses the other engagement's finding", path)
		}
	}

	if !bytes.Equal(b.Members[auditbundle.BlobPath(sha)], shot) || !bytes.Equal(b.Members["authorization_document"], []byte("%PDF signed")) {
		t.Errorf("blob %q, document %q", b.Members[auditbundle.BlobPath(sha)], b.Members["authorization_document"])
	}
	var gone auditbundle.EvidenceMissing
	mustJSON(t, b.Members["evidence_missing.ndjson"], &gone)
	if gone.SHA256 != pruned {
		t.Errorf("missing = %+v", gone)
	}
	for _, c := range auditverify.Verify(b, auditverify.Options{}).Checks {
		if (c.Name == "evidence blobs" || c.Name == "authorization document") && c.Outcome != auditverify.Pass {
			t.Errorf("%s = %s %s %v", c.Name, c.Outcome, c.Detail, c.Notes)
		}
	}
	unreadable := opts
	unreadable.Blob = func(string) ([]byte, error) { return nil, errors.New("disk error") }
	if _, _, err := s.Record(ctx, eng.ID, unreadable); err == nil || !strings.Contains(err.Error(), "disk error") {
		t.Errorf("a blob that cannot be read = %v", err)
	}

	var fd auditbundle.Finding
	mustJSON(t, b.Members["findings.ndjson"], &fd)
	if fd.ID != id || fd.Status != "confirmed" || fd.Owner != "web team" || fd.DueDate != "2026-04-01" || fd.Remediation != "Encode output." ||
		fd.Priority == nil || fd.Priority.Outcome == "" || len(fd.History) != 1 || fd.History[0].Actor != "alice" ||
		fd.History[0].Note != "reproduced" || len(fd.Evidence) != 1 || fd.Evidence[0] != sha ||
		len(fd.Tickets) != 1 || fd.Tickets[0].ExternalID != "INC-7" || !bytes.Contains(fd.Details, []byte("session theft")) {
		t.Errorf("finding = %+v", fd)
	}
	var at auditbundle.Attempt
	mustJSON(t, b.Members["attempts.ndjson"], &at)
	if at.FindingID != id || at.Technique != "xss/stored" || at.Mode != AttemptModeDryRun || at.Evidence == nil {
		t.Errorf("attempt = %+v", at)
	}
	var dr auditbundle.DetectionResult
	mustJSON(t, b.Members["detection_results.ndjson"], &dr)
	if dr.ExploitAttemptID != att.ID || dr.Source != "wazuh" || dr.Verdict != "detected" ||
		dr.AlertRef != "rule:31103" || dr.QueryStatus != "answered" || dr.EvidenceAddresses == nil {
		t.Errorf("detection result = %+v", dr)
	}
	var ex auditbundle.HTTPExchange
	mustJSON(t, b.Members["http_exchanges.ndjson"], &ex)
	if ex.CaptureID != "cap-1" || ex.Protocol != "HTTP/2.0" || ex.ConnID != "conn-7" || ex.EvidenceSHA256 != exIn.EvidenceSHA256 {
		t.Errorf("http exchange = %+v", ex)
	}
	var rt auditbundle.Retest
	mustJSON(t, b.Members["retests.ndjson"], &rt)
	if rt.ID != run || rt.RetestEngagementID != other.ID || len(rt.FindingIDs) != 1 || len(rt.Results) != 1 ||
		rt.Results[0].Outcome != "fixed" || !rt.Results[0].Answered {
		t.Errorf("retest = %+v", rt)
	}
	var pt auditbundle.PersistenceTest
	mustJSON(t, b.Members["persistence_tests.ndjson"], &pt)
	if pt.Box != "sandbox-1" || pt.TeardownCmd != "rm /tmp/m-1" || pt.Status != "torn_down" {
		t.Errorf("persistence test = %+v", pt)
	}
	var h auditbundle.Host
	mustJSON(t, b.Members["hosts.ndjson"], &h)
	if h.Address != "192.0.2.10" || len(h.Services) != 1 || h.Services[0].Product != "nginx" || h.Services[0].Port != 443 {
		t.Errorf("host = %+v", h)
	}
	var ac auditbundle.AssetClass
	mustJSON(t, b.Members["asset_classes.ndjson"], &ac)
	if ac.Owner != "engagement" || ac.Criticality != "crown_jewel" || ac.DataClasses == nil || !json.Valid(ac.Match) {
		t.Errorf("asset class = %+v", ac)
	}

	// An engagement with none of these records exports each member empty.
	quiet := f.start(t, "quiet", EngagementInProgress)
	if _, err := f.engs.Finish(ctx, quiet.ID, "aborted", nil); err != nil {
		t.Fatal(err)
	}
	_, members, err := s.Record(ctx, quiet.ID, AuditExportOptions{Depth: auditbundle.DepthFull})
	if err != nil || len(members) != 16 {
		t.Fatalf("a quiet full export = %d members, %v", len(members), err)
	}
	for _, c := range members[8:] {
		if c.Records != 0 || len(c.Data) != 0 {
			t.Errorf("%s of a quiet engagement = %q", c.Kind, c.Data)
		}
	}
	if _, _, err := s.Record(ctx, quiet.ID, AuditExportOptions{Depth: "everything"}); err == nil {
		t.Error("an unknown depth was taken")
	}
}
