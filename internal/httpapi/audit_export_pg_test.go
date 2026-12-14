package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"tester-harness/internal/auditbundle"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/instancekey"
	"tester-harness/internal/redact"

	"go.uber.org/zap"
)

// An engagement exports as a bundle signed by the instance key; rows not yet
// sealed are refused unless the operator asks, and each export is recorded
// with its manifest's digest.
func TestEngagementExport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	key, _, err := instancekey.Load(filepath.Join(t.TempDir(), "instance-key"))
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Exports, f.deps.InstanceSigner = pgdb.NewAuditExports(f.pool), key
	f.deps.Version, f.deps.ExportSettings = "v-test", map[string]bool{"require_roe": true}
	h := New(f.deps).Handler()
	path := "/api/engagements/" + f.id + "/export"
	if err := f.deps.Activity.InsertBatch(ctx, []pgdb.ActivityEventInsert{{EventType: events.TypeToolCall, Source: events.SourceAgent,
		EngagementID: f.eng.ID, Status: events.StatusCompleted, CreatedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}

	if rec := call(h, http.MethodPost, path, ""); rec.Code != http.StatusConflict {
		t.Fatalf("export with an unsealed row = %d %s", rec.Code, rec.Body)
	}
	rec := call(h, http.MethodPost, path+"?allow_unsealed=1", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("export allowing unsealed rows = %d %s", rec.Code, rec.Body)
	}
	if b, err := auditbundle.Read(bytes.NewReader(rec.Body.Bytes()), auditbundle.DefaultLimits); err != nil || b.Manifest.Assurance.Unsealed != 1 {
		t.Fatalf("an export allowing unsealed rows = %+v, %v", b, err)
	}

	if _, err := f.deps.Activity.SealChain(ctx, 0); err != nil {
		t.Fatal(err)
	}
	rec = call(h, http.MethodPost, path+"?depth=audit", `{"by":"alice"}`)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/x-tar" ||
		rec.Header().Get("Content-Disposition") != `attachment; filename="engagement-`+f.id+`-audit.tar"` {
		t.Fatalf("export = %d %v", rec.Code, rec.Header())
	}
	b, err := auditbundle.Read(bytes.NewReader(rec.Body.Bytes()), auditbundle.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.VerifySignature(key.Public); err != nil {
		t.Fatal(err)
	}
	if m := b.Manifest; m.Harness != "v-test" || !m.Assurance.Settings["require_roe"] || m.Assurance.Unsealed != 0 || m.Engagement.ID != f.eng.ID {
		t.Errorf("manifest = %+v", m)
	}
	sum := rec.Header().Get("X-Manifest-SHA256")
	exported := f.deps.Bus.(*events.MemBus).Recent(events.Filter{Type: events.TypeEngagementExported})
	if n := len(exported); n != 2 || exported[n-1].Payload["manifest_sha256"] != sum || exported[n-1].Payload["by"] != "alice" ||
		exported[n-1].EngagementID != f.eng.ID || exported[0].Payload["by"] != "admin" {
		t.Errorf("export events = %+v, want two, the last for manifest %s by alice", exported, sum)
	}

	for name, c := range map[string]struct {
		path, body string
		deps       Deps
		want       int
	}{
		"a bad id":        {"/api/engagements/x/export", "", f.deps, http.StatusBadRequest},
		"another depth":   {path + "?depth=everything", "", f.deps, http.StatusBadRequest},
		"full, running":   {path + "?depth=full", "", f.deps, http.StatusConflict},
		"full, no report": {path + "?depth=full", "", Deps{Exports: f.deps.Exports, InstanceSigner: key}, http.StatusServiceUnavailable},
		"a bad body":      {path, "{", f.deps, http.StatusBadRequest},
		"no engagement":   {"/api/engagements/999999/export", "", f.deps, http.StatusNotFound},
		"no export":       {path, "", Deps{}, http.StatusServiceUnavailable},
		"no instance key": {path, "", Deps{Exports: f.deps.Exports}, http.StatusServiceUnavailable},
	} {
		if rec := call(New(c.deps).Handler(), http.MethodPost, c.path, c.body); rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.want)
		}
	}
}

// A finished engagement exports at full depth: the audit members, its report
// rendered at the export's time, and its findings.
func TestEngagementFullExport(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newPGFixture(t)
	key, _, err := instancekey.Load(filepath.Join(t.TempDir(), "instance-key"))
	if err != nil {
		t.Fatal(err)
	}
	f.deps.Exports, f.deps.InstanceSigner = pgdb.NewAuditExports(f.pool), key
	h := New(f.deps).Handler()
	if _, _, err := f.deps.Engagements.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: f.eng.ID, TargetID: f.eng.TargetID,
		Title: "Stored XSS", Severity: "HIGH", Fingerprint: "fp-full"}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.deps.Engagements.Finish(ctx, f.eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	rec := call(h, http.MethodPost, "/api/engagements/"+f.id+"/export?depth=full&allow_unsealed=1", `{"by":"alice"}`)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Disposition") != `attachment; filename="engagement-`+f.id+`-full.tar"` {
		t.Fatalf("full export = %d %v %s", rec.Code, rec.Header(), rec.Body)
	}
	b, err := auditbundle.Read(bytes.NewReader(rec.Body.Bytes()), auditbundle.DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if b.Manifest.Depth != auditbundle.DepthFull || !bytes.Contains(b.Members["report.md"], []byte("Stored XSS")) ||
		!bytes.Contains(b.Members["findings.ndjson"], []byte("fp-full")) {
		t.Errorf("full bundle: depth %q, report %q, findings %q", b.Manifest.Depth, b.Members["report.md"], b.Members["findings.ndjson"])
	}
	var rep map[string]any
	if err := json.Unmarshal(b.Members["report.json"], &rep); err != nil || rep["generated_at"] != b.Manifest.ExportedAt {
		t.Errorf("report.json generated at %v, exported at %s (%v)", rep["generated_at"], b.Manifest.ExportedAt, err)
	}
	exported := f.deps.Bus.(*events.MemBus).Recent(events.Filter{Type: events.TypeEngagementExported})
	if len(exported) != 1 || exported[0].Payload["depth"] != auditbundle.DepthFull || exported[0].Title != "Full bundle exported" {
		t.Errorf("export events = %+v", exported)
	}
	if _, ok := b.Members["evidence_missing.ndjson"]; ok {
		t.Error("a full export without include holds the evidence")
	}

	// With its evidence: every blob the index cites, or the list of those
	// no longer stored.
	store, err := evidence.New(t.TempDir(), 0, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	ref, err := store.Put([]byte("nmap output"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO harness.evidence_blobs (sha256, bytes) VALUES ($1, 11)`, ref.SHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id) VALUES ($1, $2, 'tool_output', 'tool_runs', 'r1')`,
		ref.SHA256, f.eng.ID); err != nil {
		t.Fatal(err)
	}
	f.deps.Evidence = store
	path := "/api/engagements/" + f.id + "/export?allow_unsealed=1&depth=full"
	rec = call(New(f.deps).Handler(), http.MethodPost, path+"&include=evidence,authorization", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("full export with evidence = %d %s", rec.Code, rec.Body)
	}
	if b, err = auditbundle.Read(bytes.NewReader(rec.Body.Bytes()), auditbundle.DefaultLimits); err != nil ||
		b.Members[auditbundle.BlobPath(ref.SHA256)] == nil || b.Members["evidence_missing.ndjson"] == nil {
		t.Errorf("full export with evidence = %v, %v", b, err)
	}
	for name, c := range map[string]struct {
		path string
		deps Deps
		want int
	}{
		"include at audit depth": {"/api/engagements/" + f.id + "/export?depth=audit&include=evidence", f.deps, http.StatusBadRequest},
		"include something else": {path + "&include=evidence,secrets", f.deps, http.StatusBadRequest},
		"no evidence store": {path + "&include=evidence", Deps{Exports: f.deps.Exports, InstanceSigner: key, Report: f.deps.Report},
			http.StatusServiceUnavailable},
	} {
		if rec := call(New(c.deps).Handler(), http.MethodPost, c.path, ""); rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.want)
		}
	}
}
