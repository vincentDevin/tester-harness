package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Without Postgres the authorization routes degrade instead of panicking.
func TestAuthorizationRoutesWithoutStore(t *testing.T) {
	t.Parallel()
	h := New(Deps{}).Handler()
	if rec := get(h, "/api/authorizations"); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Errorf("list = %d %s", rec.Code, rec.Body.String())
	}
	for _, path := range []string{"/api/authorizations/1", "/api/authorizations/1/document", "/api/authorizations/1/program/roe", "/api/engagements/1/authorization"} {
		if rec := get(h, path); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want 503", path, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/engagements/1/authorization", strings.NewReader(`{"authorization_id":1}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("PUT = %d, want 503", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/authorizations", strings.NewReader("")))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("POST = %d, want 503", rec.Code)
	}
}

func TestParseWhen(t *testing.T) {
	t.Parallel()
	loc := time.FixedZone("UTC+2", 2*3600)
	cases := []struct {
		in       string
		endOfDay bool
		want     time.Time
	}{
		{"2026-03-01T10:00:00Z", false, time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)},
		{"2026-03-01T10:00", false, time.Date(2026, 3, 1, 10, 0, 0, 0, loc)},
		{"2026-03-01", false, time.Date(2026, 3, 1, 0, 0, 0, 0, loc)},
		{" 2026-03-01 ", true, time.Date(2026, 3, 2, 0, 0, 0, 0, loc)},
	}
	for _, c := range cases {
		got, err := parseWhen(c.in, loc, c.endOfDay)
		if err != nil || got == nil || !got.Equal(c.want) {
			t.Errorf("parseWhen(%q, %v) = %v, %v; want %v", c.in, c.endOfDay, got, err, c.want)
		}
	}
	if got, err := parseWhen("  ", loc, true); got != nil || err != nil {
		t.Errorf("blank = %v, %v; want nil, nil", got, err)
	}
	if _, err := parseWhen("03/01/2026", loc, false); err == nil {
		t.Error("accepted a US-style date")
	}
}
