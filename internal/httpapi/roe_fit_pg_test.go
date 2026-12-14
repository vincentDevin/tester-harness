package httpapi

import (
	"encoding/json"
	"net/http"
	"strconv"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
)

// TestRoEFitFlagsScopeOutsideTheAuthorization checks a draft scope against the
// attached authorization as signing will, without storing anything.
func TestRoEFitFlagsScopeOutsideTheAuthorization(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	h := New(Deps{Engagements: f.eng, Authorizations: pgdb.NewAuthorizations(f.pool), RoEs: pgdb.NewRoEs(f.pool), Bus: f.bus}).Handler()

	fields := letterFields("alice")
	fields["scope"] = apiScope
	rec := f.upload(t, "%PDF fit", fields)
	if rec.Code != http.StatusCreated {
		t.Fatalf("upload = %d %s", rec.Code, rec.Body)
	}
	auth := decodeView(t, rec)
	scoped, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "fit", Target: "198.51.100.10", Scope: []byte(`{"cidrs":["198.51.100.10/32"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.eng.SetAuthorization(f.ctx, scoped.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	bare, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "bare", Target: "192.0.2.1", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}

	fit := func(engID int64, scope string) (int, pgdb.AuthorizationFit) {
		t.Helper()
		rec := postJSON(t, h, "/api/engagements/"+strconv.FormatInt(engID, 10)+"/roe/fit", map[string]any{"scope": json.RawMessage(scope)})
		var out pgdb.AuthorizationFit
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	if code, out := fit(scoped.ID, `{"cidrs":["198.51.100.0/25"],"deny":{"cidrs":["198.51.100.9/32"]}}`); code != http.StatusOK ||
		!out.MachineChecked || out.Within == nil || !*out.Within {
		t.Errorf("a scope inside = %d %+v", code, out)
	}
	if code, out := fit(scoped.ID, `{"cidrs":["203.0.113.0/24"]}`); code != http.StatusOK ||
		out.Within == nil || *out.Within || out.Outside == "" {
		t.Errorf("a scope outside = %d %+v", code, out)
	}
	if code, out := fit(bare.ID, `{"cidrs":["203.0.113.0/24"]}`); code != http.StatusOK || out.MachineChecked || out.Within != nil {
		t.Errorf("no authorization attached = %d %+v", code, out)
	}
	if code, _ := fit(scoped.ID, `{"cidrs":["203.0.113.0/24"],"bogus":1}`); code != http.StatusBadRequest {
		t.Errorf("an unreadable scope = %d, want 400", code)
	}
	if code, _ := fit(999999, `{}`); code != http.StatusNotFound {
		t.Errorf("an unknown engagement = %d, want 404", code)
	}
	if rec := postJSON(t, h, "/api/engagements/x/roe/fit", map[string]any{}); rec.Code != http.StatusBadRequest {
		t.Errorf("a bad id = %d, want 400", rec.Code)
	}
	if rec := postJSON(t, h, "/api/engagements/1/roe/fit", "not an object"); rec.Code != http.StatusBadRequest {
		t.Errorf("a bad body = %d, want 400", rec.Code)
	}
}
