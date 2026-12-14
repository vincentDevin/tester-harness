package httpapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func call(h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(method, path, bytes.NewBufferString(body)))
	return rec
}

func TestInterceptRulesWithoutPostgres(t *testing.T) {
	h := New(Deps{InterceptStrict: true}).Handler()
	rec := get(h, "/api/intercept-rules")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d", rec.Code)
	}
	var got struct {
		Items    []any  `json:"items"`
		Fallback string `json:"fallback"`
		Enforced bool   `json:"enforced"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got.Items == nil || got.Fallback != "ask" || got.Enforced {
		t.Fatalf("list = %s (%v), want empty items, fallback ask, not enforced", rec.Body.String(), err)
	}
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/intercept-rules", `{}`},
		{http.MethodPut, "/api/intercept-rules/1", `{}`},
		{http.MethodDelete, "/api/intercept-rules/1", ``},
		{http.MethodPost, "/api/intercept-rules/test", `{"line":"ls"}`},
	} {
		if rec := call(h, c.method, c.path, c.body); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s = %d, want 503", c.method, c.path, rec.Code)
		}
	}
}

func TestInterceptRulesBadRequests(t *testing.T) {
	h := New(Deps{}).Handler()
	for _, c := range []struct{ method, path, body string }{
		{http.MethodPost, "/api/intercept-rules", `{`},
		{http.MethodPut, "/api/intercept-rules/x", `{}`},
		{http.MethodPut, "/api/intercept-rules/1", `[`},
		{http.MethodDelete, "/api/intercept-rules/x", ``},
		{http.MethodPost, "/api/intercept-rules/test", `{`},
		{http.MethodPost, "/api/intercept-rules/test", `{"line":"  "}`},
		{http.MethodPost, "/api/intercept-rules/test", `{"line":"` + strings.Repeat("a", maxTestLine+1) + `"}`},
	} {
		if rec := call(h, c.method, c.path, c.body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s %s %.40q = %d, want 400", c.method, c.path, c.body, rec.Code)
		}
	}
}
