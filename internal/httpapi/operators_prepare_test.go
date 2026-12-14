package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOperatorKeyPrepareWithoutStore(t *testing.T) {
	t.Parallel()
	h := New(Deps{}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/operators/1/keys/prepare", strings.NewReader(`{"public_key":""}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("prepare without a store = %d, want 503", rec.Code)
	}
}

func TestRoEFitWithoutStore(t *testing.T) {
	t.Parallel()
	h := New(Deps{}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/engagements/1/roe/fit", strings.NewReader(`{"scope":{}}`)))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("fit without a store = %d, want 503", rec.Code)
	}
}
