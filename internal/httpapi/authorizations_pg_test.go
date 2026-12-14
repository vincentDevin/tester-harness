package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

type authzFixture struct {
	ctx  context.Context
	pool *pgdb.Pool
	eng  *pgdb.Engagements
	bus  *events.MemBus
	h    http.Handler
}

func newAuthzFixture(t *testing.T) authzFixture {
	t.Helper()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	eng := pgdb.NewEngagements(pool)
	eng.SetTargets(pgdb.NewTargets(pool))
	bus := events.NewMemBusWithDrain(nil, 32, events.DrainConfig{}, zap.NewNop())
	h := New(Deps{
		Engagements:    eng,
		Authorizations: pgdb.NewAuthorizations(pool),
		Bus:            bus,
		Loc:            time.UTC,
	}).Handler()
	return authzFixture{ctx: ctx, pool: pool, eng: eng, bus: bus, h: h}
}

// upload posts a multipart authorization; fields with an empty value are omitted.
func (f authzFixture) upload(t *testing.T, doc string, fields map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	for k, v := range fields {
		if v != "" {
			_ = mw.WriteField(k, v)
		}
	}
	if doc != "" {
		hdr := textproto.MIMEHeader{}
		hdr.Set("Content-Disposition", `form-data; name="document"; filename="../letters/signed.pdf"`)
		hdr.Set("Content-Type", "application/pdf")
		part, err := mw.CreatePart(hdr)
		if err != nil {
			t.Fatalf("create part: %v", err)
		}
		_, _ = part.Write([]byte(doc))
	}
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/api/authorizations", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func (f authzFixture) put(path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, path, strings.NewReader(body)))
	return rec
}

func decodeView(t *testing.T, rec *httptest.ResponseRecorder) authorizationView {
	t.Helper()
	var v authorizationView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %s: %v", rec.Body.String(), err)
	}
	return v
}

func letterFields(attester string) map[string]string {
	return map[string]string{
		"title":         "Q1 external test",
		"client_name":   "Example Corp",
		"scope_summary": "198.51.100.0/24",
		"attested_by":   attester,
		"attestation":   "signature confirmed by phone",
	}
}

func TestRecordAndAttachAuthorization(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)

	rec := f.upload(t, "signed letter", letterFields("alice"))
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body.String())
	}
	created := decodeView(t, rec)
	if !created.InForce || created.AttestedBy != "alice" || created.Filename != "signed.pdf" {
		t.Fatalf("created = %+v, want an in-force record attested by alice, filename stripped of its path", created)
	}
	id := strconv.FormatInt(created.ID, 10)

	// Same document again: the original record stands and the operator is told.
	rec = f.upload(t, "signed letter", letterFields("someone-else"))
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already recorded as authorization "+id) {
		t.Fatalf("re-upload = %d %s, want 409 naming the existing id", rec.Code, rec.Body.String())
	}

	if rec := get(f.h, "/api/authorizations"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"in_force":true`) {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(f.h, "/api/authorizations/"+id); rec.Code != 200 || decodeView(t, rec).ClientName != "Example Corp" {
		t.Fatalf("get = %d %s", rec.Code, rec.Body.String())
	}

	rec = get(f.h, "/api/authorizations/"+id+"/document")
	if rec.Code != 200 || rec.Body.String() != "signed letter" {
		t.Fatalf("document = %d %q", rec.Code, rec.Body.String())
	}
	for header, want := range map[string]string{
		"Content-Type":            "application/pdf",
		"Content-Disposition":     `attachment; filename=signed.pdf`,
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "sandbox; default-src 'none'",
	} {
		if got := rec.Header().Get(header); got != want {
			t.Errorf("%s = %q, want %q", header, got, want)
		}
	}

	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "attach", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	engPath := "/api/engagements/" + strconv.FormatInt(eng.ID, 10) + "/authorization"
	if rec := get(f.h, engPath); rec.Code != http.StatusNotFound {
		t.Errorf("authorization of a bare engagement = %d, want 404", rec.Code)
	}

	rec = f.put(engPath, `{"authorization_id":`+id+`}`)
	if rec.Code != 200 {
		t.Fatalf("attach = %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(f.h, engPath); rec.Code != 200 || decodeView(t, rec).ID != created.ID {
		t.Fatalf("engagement authorization = %d %s", rec.Code, rec.Body.String())
	}

	recorded := f.bus.Recent(events.Filter{Type: events.TypeAuthorizationRecorded})
	attached := f.bus.Recent(events.Filter{Type: events.TypeAuthorizationAttached, EngagementID: eng.ID})
	if len(recorded) != 1 || len(attached) != 1 {
		t.Fatalf("events: %d recorded, %d attached; want one each (a refused re-upload publishes nothing)", len(recorded), len(attached))
	}
	if recorded[0].Source != events.SourceOperator || attached[0].Payload["authorization_id"] != created.ID {
		t.Errorf("events = %+v / %+v", recorded[0], attached[0])
	}
}

func TestAuthorizationUploadValidation(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)

	noAttester := letterFields("")
	badDate := letterFields("alice")
	badDate["valid_until"] = "next tuesday"
	badFrom := letterFields("alice")
	badFrom["valid_from"] = "soon"

	for name, rec := range map[string]*httptest.ResponseRecorder{
		"no attester": f.upload(t, "a", noAttester),
		"no document": f.upload(t, "", letterFields("alice")),
		"bad until":   f.upload(t, "b", badDate),
		"bad from":    f.upload(t, "c", badFrom),
	} {
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s, want 400", name, rec.Code, rec.Body.String())
		}
	}

	req := httptest.NewRequest(http.MethodPost, "/api/authorizations", strings.NewReader(`{"title":"json"}`))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("non-multipart upload = %d, want 400", rec.Code)
	}

	// A bare end date covers that whole day.
	dated := letterFields("alice")
	dated["valid_from"] = "2020-01-01"
	dated["valid_until"] = "2020-01-31"
	rec = f.upload(t, "dated", dated)
	if rec.Code != http.StatusCreated {
		t.Fatalf("dated upload = %d %s", rec.Code, rec.Body.String())
	}
	v := decodeView(t, rec)
	if !v.ValidUntil.Equal(time.Date(2020, 2, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("valid_until = %v, want the end of 31 Jan", v.ValidUntil)
	}
	if v.InForce || !strings.Contains(v.NotInForceReason, "expired") {
		t.Errorf("an expired window reads in force: %+v", v)
	}
}

func TestAttachRefusals(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)

	current := decodeView(t, f.upload(t, "current", letterFields("alice")))
	expiredFields := letterFields("alice")
	expiredFields["valid_from"] = "2020-01-01T00:00:00Z"
	expiredFields["valid_until"] = "2020-06-01T00:00"
	expired := decodeView(t, f.upload(t, "expired", expiredFields))

	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "refusals", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	engPath := "/api/engagements/" + strconv.FormatInt(eng.ID, 10) + "/authorization"
	body := func(id int64) string { return `{"authorization_id":` + strconv.FormatInt(id, 10) + `}` }

	cases := []struct {
		name, path, body string
		want             int
	}{
		{"expired", engPath, body(expired.ID), http.StatusUnprocessableEntity},
		{"unknown authorization", engPath, body(current.ID + 1000), http.StatusNotFound},
		{"unknown engagement", "/api/engagements/999999/authorization", body(current.ID), http.StatusNotFound},
		{"bad body", engPath, `{"authorization_id":"one"}`, http.StatusBadRequest},
		{"zero id", engPath, `{}`, http.StatusBadRequest},
		{"bad engagement id", "/api/engagements/x/authorization", body(current.ID), http.StatusBadRequest},
	}
	for _, c := range cases {
		if rec := f.put(c.path, c.body); rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, rec.Code, rec.Body.String(), c.want)
		}
	}

	if _, err := f.eng.Finish(f.ctx, eng.ID, "complete", nil); err != nil {
		t.Fatalf("finish: %v", err)
	}
	if rec := f.put(engPath, body(current.ID)); rec.Code != http.StatusConflict {
		t.Errorf("attach to a finished engagement = %d %s, want 409", rec.Code, rec.Body.String())
	}
	if n := len(f.bus.Recent(events.Filter{Type: events.TypeAuthorizationAttached})); n != 0 {
		t.Errorf("%d attach events published for refused attaches", n)
	}
}

func TestAuthorizationDocumentIntegrityAndErrors(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)

	v := decodeView(t, f.upload(t, "original", letterFields("alice")))
	id := strconv.FormatInt(v.ID, 10)

	// A record with no filename still downloads under a safe name.
	if _, err := f.pool.Exec(f.ctx, `UPDATE harness.authorizations SET filename = '' WHERE id = $1`, v.ID); err != nil {
		t.Fatalf("clear filename: %v", err)
	}
	rec := get(f.h, "/api/authorizations/"+id+"/document")
	if want := "attachment; filename=authorization-" + id; rec.Code != 200 || rec.Header().Get("Content-Disposition") != want {
		t.Errorf("unnamed document = %d %q, want %q", rec.Code, rec.Header().Get("Content-Disposition"), want)
	}

	if _, err := f.pool.Exec(f.ctx, `UPDATE harness.authorizations SET document = 'swapped' WHERE id = $1`, v.ID); err != nil {
		t.Fatalf("tamper: %v", err)
	}
	if rec := get(f.h, "/api/authorizations/"+id+"/document"); rec.Code != http.StatusInternalServerError ||
		!strings.Contains(rec.Body.String(), "integrity check") {
		t.Errorf("tampered document = %d %s, want 500 with an integrity complaint", rec.Code, rec.Body.String())
	}

	for path, want := range map[string]int{
		"/api/authorizations/x":               http.StatusBadRequest,
		"/api/authorizations/999999":          http.StatusNotFound,
		"/api/authorizations/x/document":      http.StatusBadRequest,
		"/api/authorizations/999999/document": http.StatusNotFound,
		"/api/engagements/x/authorization":    http.StatusBadRequest,
	} {
		if rec := get(f.h, path); rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
}
