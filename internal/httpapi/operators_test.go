package httpapi

import (
	"net/http"
	"testing"
)

// Without Postgres the operator and sign-off routes refuse with 503, after
// refusing a malformed id or body with 400.
func TestOperatorsAPIWithoutPostgres(t *testing.T) {
	h := New(Deps{}).Handler()
	for _, tc := range []struct {
		method, path, body string
		want               int
	}{
		{http.MethodGet, "/api/operators", "", http.StatusServiceUnavailable},
		{http.MethodPost, "/api/operators", "{", http.StatusBadRequest},
		{http.MethodPost, "/api/operators", `{"handle":"alice"}`, http.StatusServiceUnavailable},
		{http.MethodPost, "/api/operators/x/keys", `{}`, http.StatusBadRequest},
		{http.MethodPost, "/api/operators/1/keys", "{", http.StatusBadRequest},
		{http.MethodPost, "/api/operators/1/keys", `{}`, http.StatusServiceUnavailable},
		{http.MethodPost, "/api/operators/1/keys/k/revoke", "{", http.StatusBadRequest},
		{http.MethodPost, "/api/operators/1/keys/k/revoke", `{}`, http.StatusServiceUnavailable},
		{http.MethodPost, "/api/operators/x/disable", "", http.StatusBadRequest},
		{http.MethodPost, "/api/operators/1/disable", "", http.StatusServiceUnavailable},
		{http.MethodGet, "/api/signoffs/x", "", http.StatusBadRequest},
		{http.MethodGet, "/api/signoffs/1", "", http.StatusServiceUnavailable},
	} {
		if rec := call(h, tc.method, tc.path, tc.body); rec.Code != tc.want {
			t.Errorf("%s %s %q = %d %s, want %d", tc.method, tc.path, tc.body, rec.Code, rec.Body.String(), tc.want)
		}
	}
}
