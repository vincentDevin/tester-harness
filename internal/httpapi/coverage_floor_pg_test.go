package httpapi

import (
	"bytes"
	"context"
	"errors"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/capability"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/secretvault"
	"tester-harness/internal/vantage"
)

func postRaw(h http.Handler, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	return rec
}

func TestCapabilityRoutesErrorsAndDefaults(t *testing.T) {
	noLayer := New(Deps{}).Handler()
	if rec := get(noLayer, "/api/capabilities"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("list without layer = %d, want 503", rec.Code)
	}
	if rec := get(noLayer, "/api/capabilities/abc"); rec.Code != http.StatusBadRequest {
		t.Errorf("get bad id = %d, want 400", rec.Code)
	}
	if rec := get(noLayer, "/api/capabilities/1"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("get without layer = %d, want 503", rec.Code)
	}
	if rec := postJSON(t, noLayer, "/api/capabilities/1/adopt/prepare", map[string]any{}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("prepare without layer = %d, want 503", rec.Code)
	}
	if rec := postJSON(t, noLayer, "/api/capabilities/1/adopt", map[string]any{"envelope": map[string]any{}}); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("adopt without layer = %d, want 503", rec.Code)
	}
	for _, action := range []string{"reject", "rollback"} {
		if rec := postJSON(t, noLayer, "/api/capabilities/1/"+action, map[string]any{}); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s without layer = %d, want 503", action, rec.Code)
		}
	}

	f := newPGFixture(t)
	f.deps.Capabilities = capability.NewService(pgdb.NewCapabilityRevisions(f.pool), capability.NewRegistry(nil), nil)
	h := New(f.deps).Handler()
	rec := get(h, "/api/capabilities?limit=1")
	if rec.Code != http.StatusOK {
		t.Fatalf("list empty layer = %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), `"revisions":[]`) {
		t.Errorf("empty list did not encode an empty array: %s", rec.Body)
	}
	for _, tc := range []struct {
		path string
		body string
	}{
		{"/api/capabilities", "{"},
		{"/api/capabilities/1/adopt/prepare", "{"},
		{"/api/capabilities/1/adopt", "{"},
		{"/api/capabilities/1/reject", "{"},
	} {
		if rec := postRaw(h, tc.path, tc.body); rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s malformed body = %d, want 400", tc.path, rec.Code)
		}
	}
	if rec := postRaw(h, "/api/capabilities/1/adopt", `{"envelope":{}}`); rec.Code != http.StatusNotFound {
		t.Errorf("adopt unknown revision = %d %s, want 404", rec.Code, rec.Body)
	}
}

func TestWriteCapabilityErrStatuses(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code int
	}{
		{capability.ErrUnavailable, http.StatusServiceUnavailable},
		{pgdb.ErrSignoffRefused, http.StatusForbidden},
		{pgdb.ErrSignoffStale, http.StatusConflict},
		{pgdb.ErrNotFound, http.StatusNotFound},
		{errors.New("bad manifest"), http.StatusBadRequest},
	} {
		rec := httptest.NewRecorder()
		writeCapabilityErr(rec, tc.err)
		if rec.Code != tc.code {
			t.Errorf("writeCapabilityErr(%v) = %d, want %d", tc.err, rec.Code, tc.code)
		}
	}
}

func TestConsoleSurfacesDefaultsAndErrors(t *testing.T) {
	noDeps := New(Deps{}).Handler()
	for _, path := range []string{
		"/api/engagements/abc/vantages",
		"/api/engagements/abc/created-artifacts",
		"/api/engagements/abc/captured-secrets",
	} {
		if rec := get(noDeps, path); rec.Code != http.StatusBadRequest {
			t.Errorf("GET %s bad id = %d, want 400", path, rec.Code)
		}
	}

	f := newPGFixture(t)
	h := New(f.deps).Handler()
	if rec := get(h, "/api/engagements/999999/vantages"); rec.Code != http.StatusNotFound {
		t.Errorf("GET unknown engagement vantages = %d, want 404", rec.Code)
	}
	if rec := get(h, "/api/engagements/"+f.id+"/vantages"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"vantage":"default"`) {
		t.Errorf("vantages without stores = %d %s", rec.Code, rec.Body)
	}
	if rec := get(h, "/api/engagements/"+f.id+"/created-artifacts"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Errorf("created artifacts without store = %d %s", rec.Code, rec.Body)
	}
	if rec := get(h, "/api/engagements/"+f.id+"/captured-secrets"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Errorf("captured secrets without store = %d %s", rec.Code, rec.Body)
	}

	ctx := context.Background()
	f.deps.VantageArtifacts = pgdb.NewVantageArtifacts(f.pool)
	f.deps.VantageNames = []string{"edge"}
	for _, kind := range []string{vantage.KindSession, vantage.KindCapabilityURL, vantage.KindArtifact} {
		if _, err := f.deps.VantageArtifacts.Record(ctx, vantage.RecordInput{
			EngagementID: f.eng.ID, Kind: kind, Label: kind, Value: "value-" + kind, Vantage: "edge",
		}); err != nil {
			t.Fatalf("record %s: %v", kind, err)
		}
	}
	if _, err := f.pool.Exec(ctx, `UPDATE harness.vantage_artifacts SET last_used_at = now() WHERE engagement_id = $1`, f.eng.ID); err != nil {
		t.Fatal(err)
	}
	rec := get(New(f.deps).Handler(), "/api/engagements/"+f.id+"/vantages")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"sessions":1`) ||
		!strings.Contains(rec.Body.String(), `"capability_urls":1`) || !strings.Contains(rec.Body.String(), `"artifacts":1`) ||
		!strings.Contains(rec.Body.String(), `"last_used_at"`) {
		t.Errorf("vantages with every kind = %d %s", rec.Code, rec.Body)
	}

	fe := newPGFixture(t)
	fe.deps.VantageArtifacts = pgdb.NewVantageArtifacts(fe.pool)
	fe.deps.CreatedArtifacts = pgdb.NewCreatedArtifacts(fe.pool)
	vault, err := secretvault.New(pgdb.NewCapturedSecrets(fe.pool), make([]byte, 32), "test", zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	fe.deps.Secrets = vault
	fe.pool.Close()
	hb := New(Deps{
		VantageArtifacts: fe.deps.VantageArtifacts,
		CreatedArtifacts: fe.deps.CreatedArtifacts,
		Secrets:          fe.deps.Secrets,
	}).Handler()
	for _, path := range []string{
		"/api/engagements/1/vantages",
		"/api/engagements/1/created-artifacts",
		"/api/engagements/1/captured-secrets",
	} {
		if rec := get(hb, path); rec.Code != http.StatusInternalServerError {
			t.Errorf("GET %s with closed store = %d, want 500", path, rec.Code)
		}
	}
}

func TestAdditionalValidationAndStoreErrors(t *testing.T) {
	noDeps := New(Deps{}).Handler()
	if rec := postRaw(noDeps, "/api/lessons/abc/adopt/prepare", "{}"); rec.Code != http.StatusBadRequest {
		t.Errorf("lesson prepare bad id = %d, want 400", rec.Code)
	}
	for _, path := range []string{
		"/api/lessons/1/adopt/prepare",
		"/api/lessons/1/adopt",
		"/api/lessons/1/reject",
		"/api/lessons/1/rollback",
	} {
		if rec := postRaw(noDeps, path, "{}"); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("POST %s without store = %d, want 503", path, rec.Code)
		}
	}
	if rec := get(noDeps, "/api/methodology/%20"); rec.Code != http.StatusBadRequest {
		t.Errorf("methodology blank surface = %d, want 400", rec.Code)
	}
	if derefVersion(nil) != 0 {
		t.Error("derefVersion(nil) != 0")
	}

	f := newPGFixture(t)
	f.deps.Lessons = pgdb.NewLessons(f.pool, false)
	hl := New(f.deps).Handler()
	for _, path := range []string{"/api/lessons/1/adopt/prepare", "/api/lessons/1/reject"} {
		if rec := postRaw(hl, path, "{"); rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s malformed body = %d, want 400", path, rec.Code)
		}
	}

	if rec := get(noDeps, "/api/pocs/abc"); rec.Code != http.StatusBadRequest {
		t.Errorf("poc bad id = %d, want 400", rec.Code)
	}
	if rec := get(noDeps, "/api/pocs/1"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("poc without store = %d, want 503", rec.Code)
	}
	if rec := postRaw(noDeps, "/api/pocs/1/approve/prepare", "{"); rec.Code != http.StatusBadRequest {
		t.Errorf("poc prepare malformed body = %d, want 400", rec.Code)
	}
	if rec := postRaw(noDeps, "/api/pocs/1/approve/prepare", "{}"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("poc prepare without store = %d, want 503", rec.Code)
	}

	if rec := get(noDeps, "/api/engagements/1/generated-rules"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("generated rules without store = %d, want 503", rec.Code)
	}
	fg := newPGFixture(t)
	fg.deps.GeneratedRules = pgdb.NewGeneratedRules(fg.pool)
	fg.pool.Close()
	hg := New(fg.deps).Handler()
	if rec := get(hg, "/api/engagements/1/generated-rules"); rec.Code != http.StatusInternalServerError {
		t.Errorf("generated rules closed store = %d, want 500", rec.Code)
	}
	if rec := get(hg, "/api/engagements/1/generated-rules.zip"); rec.Code != http.StatusInternalServerError {
		t.Errorf("generated rules export closed store = %d, want 500", rec.Code)
	}
	if rec := postRaw(hg, "/api/engagements/1/generated-rules/1/review", `{"decision":"approve"}`); rec.Code != http.StatusInternalServerError {
		t.Errorf("generated rule review closed store = %d, want 500", rec.Code)
	}

	if rec := get(noDeps, "/api/vulnerabilities/abc/priority"); rec.Code != http.StatusBadRequest {
		t.Errorf("vulnerability priority bad id = %d, want 400", rec.Code)
	}
	if rec := get(noDeps, "/api/vulnerabilities/1/priority"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("vulnerability priority without store = %d, want 503", rec.Code)
	}
	if got := nonNilInt(nil); got == nil || len(got) != 0 {
		t.Errorf("nonNilInt(nil) = %#v", got)
	}

	fa := newPGFixture(t)
	fa.deps.Activity = pgdb.NewActivityEvents(fa.pool)
	fa.pool.Close()
	if rec := get(New(fa.deps).Handler(), "/api/audit/verify"); rec.Code != http.StatusInternalServerError {
		t.Errorf("audit verify closed store = %d, want 500", rec.Code)
	}

	fd := newPGFixture(t)
	fd.deps.Packs = pgdb.NewDetectionPacks(fd.pool)
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("name", "pack")
	_ = mw.Close()
	multipartReq := func() *http.Request {
		req := httptest.NewRequest(http.MethodPost, "/api/detections/packs", bytes.NewReader(body.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		return req
	}
	fd.deps.DetectionPackMaxBytes = 10
	rec := httptest.NewRecorder()
	New(fd.deps).Handler().ServeHTTP(rec, multipartReq())
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("oversize detection pack = %d, want 413 (%s)", rec.Code, rec.Body)
	}
	fd.deps.DetectionPackMaxBytes = DefaultDetectionPackMaxBytes
	rec = httptest.NewRecorder()
	New(fd.deps).Handler().ServeHTTP(rec, multipartReq())
	if rec.Code != http.StatusBadRequest {
		t.Errorf("detection pack without archive = %d, want 400", rec.Code)
	}

	fo := newPGFixture(t)
	fo.deps.Operators = pgdb.NewOperators(fo.pool)
	fo.pool.Close()
	if rec := get(New(fo.deps).Handler(), "/api/operators"); rec.Code != http.StatusInternalServerError {
		t.Errorf("operators closed store = %d, want 500", rec.Code)
	}
}
