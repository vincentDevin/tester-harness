package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/signofftest"
)

const apiScope = `{"cidrs":["198.51.100.0/24"],"deny":{"cidrs":["198.51.100.9/32"]}}`

func TestAuthorizationScopeOnUpload(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	fields := letterFields("alice")
	fields["scope"] = `{"cidrs":["198.51.100.0/24"],"windows":[]}`
	if rec := f.upload(t, "%PDF scoped", fields); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "unknown field") {
		t.Errorf("upload with a policy clause in its scope = %d %s", rec.Code, rec.Body)
	}
	fields["scope"] = apiScope
	rec := f.upload(t, "%PDF scoped", fields)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload with scope = %d %s", rec.Code, rec.Body)
	}
	v := decodeView(t, rec)
	if !v.MachineChecked || v.Scope == nil || v.ScopeSource != pgdb.ScopeFromUpload || v.ScopeSHA256 == "" {
		t.Errorf("scoped view = %+v", v)
	}
	ev := f.bus.Recent(events.Filter{Type: events.TypeAuthorizationRecorded})
	if len(ev) != 1 || ev[0].Payload["scope_sha256"] != v.ScopeSHA256 {
		t.Errorf("recorded event = %+v", ev)
	}
	if rec := f.upload(t, "%PDF unscoped", letterFields("alice")); rec.Code != http.StatusCreated || decodeView(t, rec).MachineChecked {
		t.Errorf("unscoped upload = %d %s", rec.Code, rec.Body)
	}
	if rec := postJSON(t, f.h, "/api/authorizations/prepare", map[string]any{"scope": map[string]any{}}); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "allows nothing") {
		t.Errorf("prepare with an empty scope = %d %s", rec.Code, rec.Body)
	}
}

func TestAuthorizationLateScopeAPI(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(f.pool), "alice", 1)
	created := decodeView(t, f.upload(t, "%PDF no scope yet", letterFields("alice")))
	base := fmt.Sprintf("/api/authorizations/%d/scope", created.ID)

	for name, tc := range map[string]struct {
		method, path, body string
		code               int
	}{
		"bad id":              {http.MethodPut, "/api/authorizations/x/scope", `{}`, http.StatusBadRequest},
		"broken body":         {http.MethodPut, base, `{`, http.StatusBadRequest},
		"no scope":            {http.MethodPut, base, `{"attested_by":"alice"}`, http.StatusBadRequest},
		"envelope and name":   {http.MethodPut, base, `{"scope":` + apiScope + `,"attested_by":"a","envelope":{}}`, http.StatusBadRequest},
		"nobody attests":      {http.MethodPut, base, `{"scope":` + apiScope + `}`, http.StatusBadRequest},
		"unknown":             {http.MethodPut, "/api/authorizations/999999/scope", `{"scope":` + apiScope + `,"attested_by":"a"}`, http.StatusNotFound},
		"prepare bad id":      {http.MethodPost, "/api/authorizations/x/scope/prepare", `{}`, http.StatusBadRequest},
		"prepare broken body": {http.MethodPost, base + "/prepare", `{`, http.StatusBadRequest},
		"prepare no scope":    {http.MethodPost, base + "/prepare", `{"operator":"alice"}`, http.StatusBadRequest},
		"prepare unknown":     {http.MethodPost, "/api/authorizations/999999/scope/prepare", `{"operator":"alice","key_id":"k","attestation":"a","scope":` + apiScope + `}`, http.StatusNotFound},
		"prepare bad key":     {http.MethodPost, base + "/prepare", `{"operator":"bob","key_id":"k","attestation":"a","scope":` + apiScope + `}`, http.StatusForbidden},
	} {
		if rec := call(f.h, tc.method, tc.path, tc.body); rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, tc.code)
		}
	}

	rec := call(f.h, http.MethodPost, base+"/prepare", `{"operator":"alice","key_id":"`+keyID+`","attestation":"schedule A","scope":`+apiScope+`}`)
	var p map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &p); rec.Code != http.StatusOK || err != nil || p["statement"] == "" {
		t.Fatalf("prepare = %d %s", rec.Code, rec.Body)
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	env, _ := json.Marshal(signofftest.Sign(t, priv, stmt))
	if rec := f.put(base, `{"scope":{"cidrs":["203.0.113.0/24"]},"envelope":`+string(env)+`}`); rec.Code != http.StatusConflict {
		t.Errorf("a scope other than the signed one = %d %s, want 409", rec.Code, rec.Body)
	}
	rec = f.put(base, `{"scope":`+apiScope+`,"envelope":`+string(env)+`}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("record late scope = %d %s", rec.Code, rec.Body)
	}
	if v := decodeView(t, rec); !v.MachineChecked || v.ScopeSource != pgdb.ScopeFromLate || v.ScopeAttestedBy != "alice" || v.ScopeSignoffID == nil {
		t.Errorf("late scope view = %+v", v)
	}
	if ev := f.bus.Recent(events.Filter{Type: events.TypeAuthorizationScope}); len(ev) != 1 || ev[0].Payload["scope_attested_by"] != "alice" {
		t.Errorf("scope event = %+v", ev)
	}
	if rec := f.put(base, `{"scope":`+apiScope+`,"attested_by":"bob"}`); rec.Code != http.StatusConflict {
		t.Errorf("second scope = %d, want 409", rec.Code)
	}
	if rec := call(f.h, http.MethodPost, base+"/prepare", `{"operator":"alice","key_id":"`+keyID+`","attestation":"a","scope":`+apiScope+`}`); rec.Code != http.StatusConflict {
		t.Errorf("prepare a second scope = %d, want 409", rec.Code)
	}
}

func TestAuthorizationLateScopeRequiresSignature(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	created := decodeView(t, f.upload(t, "%PDF typed", letterFields("alice")))
	f.h = New(Deps{Engagements: f.eng, Authorizations: pgdb.NewAuthorizations(f.pool), Bus: f.bus, Loc: time.UTC,
		RequireOperatorSignature: true}).Handler()
	if rec := f.put(fmt.Sprintf("/api/authorizations/%d/scope", created.ID), `{"scope":`+apiScope+`,"attested_by":"alice"}`); rec.Code != http.StatusForbidden {
		t.Errorf("typed late scope under REQUIRE_OPERATOR_SIGNATURE = %d %s, want 403", rec.Code, rec.Body)
	}
}

func TestAuthorizationScopeWithoutPostgres(t *testing.T) {
	h := New(Deps{}).Handler()
	for _, tc := range []struct{ method, path string }{
		{http.MethodPut, "/api/authorizations/1/scope"},
		{http.MethodPost, "/api/authorizations/1/scope/prepare"},
	} {
		if rec := call(h, tc.method, tc.path, `{"scope":`+apiScope+`,"attested_by":"a"}`); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}
}
