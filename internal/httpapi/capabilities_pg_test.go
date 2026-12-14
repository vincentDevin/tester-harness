package httpapi

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/capability"
	pgdb "tester-harness/internal/database/postgres"
)

func TestCapabilityRoutesStageAdoptRejectRollback(t *testing.T) {
	f := newPGFixture(t)
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `INSERT INTO harness.engagement_outcomes
		(engagement_id, target, findings_by_disposition, findings_by_severity, attempts, scope_coverage, cost)
		VALUES ($1, 'app.example.com', '{}', '{}', '{}', '{}', '{}')`, f.eng.ID); err != nil {
		t.Fatal(err)
	}
	var lessonID int64
	if err := f.pool.QueryRow(ctx, `INSERT INTO harness.lessons
		(fingerprint, surface, proposed_change, status, proposed_by)
		VALUES ('http-cap-lesson', 'tool_heuristics', '{}', 'adopted', 'agent') RETURNING id`).Scan(&lessonID); err != nil {
		t.Fatal(err)
	}
	svc := capability.NewService(pgdb.NewCapabilityRevisions(f.pool), capability.NewRegistry(nil), nil)
	f.deps.Capabilities = svc
	h := New(f.deps).Handler()

	// 503 without the layer.
	if rec := postJSON(t, New(Deps{}).Handler(), "/api/capabilities", map[string]any{}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("nil service stage = %d, want 503", rec.Code)
	}

	// Stage.
	body := map[string]any{
		"kind": "skill", "name": "web-recon", "content": map[string]any{"content": "# Recon"},
		"engagement_id": f.eng.ID, "by": "agent",
	}
	rec := postJSON(t, h, "/api/capabilities", body)
	if rec.Code != 200 {
		t.Fatalf("POST /api/capabilities = %d %s", rec.Code, rec.Body)
	}
	var rev capability.Revision
	if err := json.Unmarshal(rec.Body.Bytes(), &rev); err != nil {
		t.Fatal(err)
	}
	if rev.ID == 0 || rev.Status != capability.StatusStaged || rev.Kind != capability.KindSkill {
		t.Fatalf("staged = %+v", rev)
	}
	if rec := postJSON(t, h, "/api/capabilities", map[string]any{"kind": "scope", "name": "x", "content": map[string]any{}}); rec.Code != http.StatusBadRequest {
		t.Errorf("immutable kind stage = %d, want 400", rec.Code)
	}

	// List and get.
	rec = get(h, "/api/capabilities?status=staged&kind=skill")
	if rec.Code != 200 {
		t.Fatalf("GET /api/capabilities = %d %s", rec.Code, rec.Body)
	}
	var list struct {
		Revisions  []capability.Revision `json:"revisions"`
		Active     []capability.Active   `json:"active"`
		Reloadable []string              `json:"reloadable"`
		Immutable  []string              `json:"immutable"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
		t.Fatal(err)
	}
	if len(list.Revisions) != 1 || list.Reloadable == nil || len(list.Immutable) < 9 {
		t.Errorf("list = %+v", list)
	}
	if rec := get(h, "/api/capabilities?limit=nope"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad limit = %d", rec.Code)
	}
	if rec := get(h, "/api/capabilities/"+strconv.FormatInt(rev.ID, 10)); rec.Code != 200 || !strings.Contains(rec.Body.String(), "web-recon") {
		t.Errorf("get revision = %d %s", rec.Code, rec.Body)
	}
	if rec := get(h, "/api/capabilities/999999"); rec.Code != http.StatusNotFound {
		t.Errorf("get missing = %d", rec.Code)
	}

	// Prepare, sign and adopt through the HTTP surface.
	rec = postJSON(t, h, "/api/capabilities/"+strconv.FormatInt(rev.ID, 10)+"/adopt/prepare", map[string]any{
		"operator": "alice", "key_id": "missing", "attestation": "reviewed",
	})
	if rec.Code != http.StatusForbidden {
		t.Errorf("prepare with unknown key = %d %s", rec.Code, rec.Body)
	}
	ops := pgdb.NewOperators(f.pool)
	op, err := ops.Create(ctx, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, ed25519.SeedSize)
	for i := range raw {
		raw[i] = 11
	}
	priv := ed25519.NewKeyFromSeed(raw)
	keyID := attest.KeyID(priv.Public().(ed25519.PublicKey))
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", priv.Public().(ed25519.PublicKey), keyID, "test", nil); err != nil {
		t.Fatal(err)
	}
	rec = postJSON(t, h, "/api/capabilities/"+strconv.FormatInt(rev.ID, 10)+"/adopt/prepare", map[string]any{
		"operator": "alice", "key_id": keyID, "attestation": "reviewed the skill diff",
	})
	if rec.Code != 200 {
		t.Fatalf("prepare = %d %s", rec.Code, rec.Body)
	}
	var prep struct {
		Statement   string `json:"statement"`
		PayloadType string `json:"payload_type"`
		Canonical   string `json:"canonical"`
		SHA256      string `json:"sha256"`
		Summary     string `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &prep); err != nil {
		t.Fatal(err)
	}
	if prep.Statement == "" || prep.PayloadType != attest.PayloadType || prep.Canonical == "" || prep.SHA256 == "" || !strings.Contains(prep.Summary, "web-recon") {
		t.Fatalf("prepared response = %+v", prep)
	}
	p, err := svc.PrepareAdoption(ctx, rev.ID, "alice", keyID, "reviewed the skill diff", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := attest.Sign(priv, p.Statement)
	if err != nil {
		t.Fatal(err)
	}
	rec = postJSON(t, h, "/api/capabilities/"+strconv.FormatInt(rev.ID, 10)+"/adopt", map[string]any{"envelope": env})
	if rec.Code != 200 {
		t.Fatalf("adopt = %d %s", rec.Code, rec.Body)
	}
	var active capability.Revision
	if err := json.Unmarshal(rec.Body.Bytes(), &active); err != nil || active.Status != capability.StatusActive {
		t.Fatalf("adopted = %+v, %v", active, err)
	}
	if rec := postJSON(t, h, "/api/capabilities/"+strconv.FormatInt(rev.ID, 10)+"/adopt", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("adopt without envelope = %d", rec.Code)
	}

	// Rollback through HTTP without a body.
	req := httptest.NewRequest(http.MethodPost, "/api/capabilities/"+strconv.FormatInt(rev.ID, 10)+"/rollback", nil)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 {
		t.Fatalf("rollback = %d %s", w.Code, w.Body)
	}
	if rec := postJSON(t, h, "/api/capabilities/"+strconv.FormatInt(rev.ID, 10)+"/rollback", map[string]any{}); rec.Code != http.StatusNotFound {
		t.Errorf("second rollback = %d, want 404", rec.Code)
	}

	// Stage and reject.
	rec = postJSON(t, h, "/api/capabilities", map[string]any{
		"kind": "prompt", "name": "triage", "content": map[string]any{"content": "prefer verified"},
		"lesson_id": lessonID,
	})
	if rec.Code != 200 {
		t.Fatalf("stage lesson revision = %d %s", rec.Code, rec.Body)
	}
	var rev2 capability.Revision
	_ = json.Unmarshal(rec.Body.Bytes(), &rev2)
	rec = postJSON(t, h, "/api/capabilities/"+strconv.FormatInt(rev2.ID, 10)+"/reject", map[string]any{"by": "alice", "note": "not needed"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), capability.StatusRejected) {
		t.Fatalf("reject = %d %s", rec.Code, rec.Body)
	}
}
