package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"tester-harness/internal/httpapi"
	"tester-harness/internal/mcp"
	"tester-harness/internal/serve"
)

func TestInboundAuthBindsClientIdentity(t *testing.T) {
	var seen *mcp.ClientIdentity
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := mcp.ClientIdentityFromContext(r.Context())
		seen = &id
		w.WriteHeader(http.StatusNoContent)
	})
	h := inboundAuth("s3cret", &serve.Harness{}, next)

	cases := []struct {
		name     string
		header   string
		wantCode int
		wantKey  string
	}{
		{"admin token", "Bearer s3cret", http.StatusNoContent, "admin"},
		{"missing credential", "", http.StatusUnauthorized, ""},
		{"wrong token", "Bearer nope", http.StatusUnauthorized, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			seen = nil
			req := httptest.NewRequest(http.MethodPost, "/tools/v1/call", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.wantCode {
				t.Fatalf("code = %d, want %d", rec.Code, tc.wantCode)
			}
			if tc.wantKey == "" {
				if seen != nil {
					t.Fatal("a rejected request must not reach the handler")
				}
				return
			}
			if seen == nil || seen.Key != tc.wantKey {
				t.Fatalf("identity = %+v, want key %q", seen, tc.wantKey)
			}
		})
	}
}

func TestInboundAuthOpenModePassesThrough(t *testing.T) {
	reached := false
	next := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true })
	inboundAuth("", &serve.Harness{}, next).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/tools/v1/tools", nil))
	if !reached {
		t.Fatal("with no auth configured the handler is served open")
	}
}

func TestBearerAuthGatesAPI(t *testing.T) {
	h := bearerAuth("s3cret", httpapi.New(httpapi.Deps{}).Handler())
	for _, tc := range []struct {
		name, header string
		want         int
	}{
		{"admin token", "Bearer s3cret", http.StatusOK},
		{"missing", "", http.StatusUnauthorized},
		{"wrong token", "Bearer nope", http.StatusUnauthorized},
		{"wrong scheme", "Basic s3cret", http.StatusUnauthorized},
		{"bare token", "s3cret", http.StatusUnauthorized},
		{"agent key", "Bearer th_agentkey", http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/api/jobs", nil)
			if tc.header != "" {
				req.Header.Set("Authorization", tc.header)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("code = %d, want %d", rec.Code, tc.want)
			}
			if tc.want == http.StatusUnauthorized && rec.Header().Get("WWW-Authenticate") != "Bearer" {
				t.Error("a rejection does not name the Bearer scheme")
			}
			if tc.want == http.StatusOK && !strings.Contains(rec.Body.String(), `"items"`) {
				t.Errorf("admitted request body = %s", rec.Body.String())
			}
		})
	}

	open := httptest.NewRecorder()
	bearerAuth("", httpapi.New(httpapi.Deps{}).Handler()).ServeHTTP(open, httptest.NewRequest(http.MethodGet, "/api/jobs", nil))
	if open.Code != http.StatusOK {
		t.Errorf("with no token configured = %d, want served open", open.Code)
	}
}
