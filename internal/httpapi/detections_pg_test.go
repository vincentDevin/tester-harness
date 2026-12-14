package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

const apiSigmaRule = `title: API Test Rule
id: api-test-1
tags:
  - attack.t1059
detection:
  sel:
    A: b
  condition: sel
`

func zipWith(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func multipartPack(t *testing.T, fields map[string]string, archive []byte) (string, *bytes.Buffer) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		_ = mw.WriteField(k, v)
	}
	if archive != nil {
		fw, err := mw.CreateFormFile("archive", "pack.zip")
		if err != nil {
			t.Fatal(err)
		}
		_, _ = fw.Write(archive)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return mw.FormDataContentType(), &body
}

func TestDetectionPacksImportAPI(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	bus := &recordedBus{}
	h := New(Deps{Packs: pgdb.NewDetectionPacks(pool), Bus: bus, Logger: zap.NewNop()}).Handler()

	do := func(ct string, body *bytes.Buffer) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, "/api/detections/packs", body)
		req.Header.Set("Content-Type", ct)
		h.ServeHTTP(rec, req)
		return rec
	}

	// Happy path: a zip with one Sigma rule and a non-rule file (ignored).
	ct, body := multipartPack(t, map[string]string{"name": "agentic", "version": "1.0", "license": "DRL", "by": "alice"},
		zipWith(t, map[string]string{"r.yml": apiSigmaRule, "README.md": "# ignore me"}))
	rec := do(ct, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("import = %d %s", rec.Code, rec.Body.String())
	}
	var out struct {
		Pack    pgdb.DetectionPack `json:"pack"`
		Skipped []any              `json:"skipped"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Pack.Name != "agentic" || out.Pack.RuleCount != 1 || out.Pack.ImportedBy != "alice" || out.Pack.ArchiveSHA256 == "" {
		t.Errorf("imported pack = %+v", out.Pack)
	}
	if len(bus.published) != 1 || bus.published[0].Type != "detection_pack_imported" {
		t.Errorf("published = %+v", bus.published)
	}

	// GET lists the imported pack.
	grec := httptest.NewRecorder()
	h.ServeHTTP(grec, httptest.NewRequest(http.MethodGet, "/api/detections/packs", nil))
	if grec.Code != http.StatusOK {
		t.Fatalf("list = %d %s", grec.Code, grec.Body.String())
	}
	var list struct {
		Packs []pgdb.DetectionPack `json:"packs"`
	}
	if err := json.Unmarshal(grec.Body.Bytes(), &list); err != nil || len(list.Packs) != 1 || list.Packs[0].ID != out.Pack.ID {
		t.Errorf("list = %+v (%v)", list, err)
	}

	// A missing name is a 400.
	ct, body = multipartPack(t, map[string]string{"version": "1.0"}, zipWith(t, map[string]string{"r.yml": apiSigmaRule}))
	if rec := do(ct, body); rec.Code != http.StatusBadRequest {
		t.Errorf("missing name = %d %s", rec.Code, rec.Body.String())
	}

	// A non-archive file is a 422 (unprocessable).
	ct, body = multipartPack(t, map[string]string{"name": "junk"}, []byte("this is not an archive"))
	if rec := do(ct, body); rec.Code != http.StatusUnprocessableEntity {
		t.Errorf("non-archive = %d %s", rec.Code, rec.Body.String())
	}

	// A body that is not multipart is a 400.
	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/detections/packs", bytes.NewReader([]byte("plain body")))
	req.Header.Set("Content-Type", "text/plain")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("non-multipart = %d %s", rec.Code, rec.Body.String())
	}
}

func TestDetectionsSelfEndpoint(t *testing.T) {
	t.Parallel()
	h := New(Deps{Logger: zap.NewNop()}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/detections/self", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("self pack = %d %s", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/zip" {
		t.Errorf("content-type = %q, want application/zip", ct)
	}
	zr, err := zip.NewReader(bytes.NewReader(rec.Body.Bytes()), int64(rec.Body.Len()))
	if err != nil {
		t.Fatalf("body is not a zip: %v", err)
	}
	foundRule := false
	for _, f := range zr.File {
		if strings.HasPrefix(f.Name, "sigma/") && strings.HasSuffix(f.Name, ".yml") {
			foundRule = true
		}
	}
	if !foundRule {
		t.Error("the self-detection zip has no Sigma rules")
	}
}

func TestDetectionPacksNoStore(t *testing.T) {
	t.Parallel()
	h := New(Deps{Logger: zap.NewNop()}).Handler()
	for _, m := range []string{http.MethodGet, http.MethodPost} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(m, "/api/detections/packs", nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s without a store = %d", m, rec.Code)
		}
	}
}
