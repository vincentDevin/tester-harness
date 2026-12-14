package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func apiKeysMux(a *API) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/api-keys", a.apiKeysList)
	mux.HandleFunc("POST /api/api-keys", a.apiKeysCreate)
	mux.HandleFunc("DELETE /api/api-keys/{id}", a.apiKeysRevoke)
	return mux
}

func TestAPIKeysListNilManager(t *testing.T) {
	h := apiKeysMux(&API{d: Deps{}})
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/api-keys", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("list = %d %s", rec.Code, rec.Body.String())
	}
}

func TestAPIKeysCreateValidation(t *testing.T) {
	h := apiKeysMux(&API{d: Deps{}})

	cases := []struct {
		name, body string
		want       int
	}{
		{"bad json", `{not json`, http.StatusBadRequest},
		{"missing name", `{"role":"viewer"}`, http.StatusBadRequest},
		{"nil manager", `{"name":"client-a","ttl_hours":24}`, http.StatusServiceUnavailable},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/api-keys", strings.NewReader(c.body)))
		if rec.Code != c.want {
			t.Errorf("%s: code = %d, want %d (%s)", c.name, rec.Code, c.want, rec.Body.String())
		}
	}
}

func TestAPIKeysRevoke(t *testing.T) {
	a := &API{d: Deps{}}

	// nil manager -> 503 through the router.
	rec := httptest.NewRecorder()
	apiKeysMux(a).ServeHTTP(rec, httptest.NewRequest(http.MethodDelete, "/api/api-keys/abc", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("revoke (nil manager) = %d, want 503", rec.Code)
	}

	// empty id (no path value set) -> 400.
	rec = httptest.NewRecorder()
	a.apiKeysRevoke(rec, httptest.NewRequest(http.MethodDelete, "/api/api-keys/", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("revoke (empty id) = %d, want 400", rec.Code)
	}
}
