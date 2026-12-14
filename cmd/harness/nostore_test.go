package main

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestNoStore pins the API cache header: operator data must never be served
// from a browser cache after the harness changed it.
func TestNoStore(t *testing.T) {
	t.Parallel()
	h := noStore(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/engagements", nil))
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
	if rec.Body.String() != "ok" {
		t.Errorf("body = %q, want the wrapped handler's", rec.Body.String())
	}
}
