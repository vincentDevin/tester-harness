package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
	"tester-harness/internal/serve"
)

// openSessionAs opens an MCP session on srv as the given client key and
// returns its id.
func openSessionAs(t *testing.T, srv *mcp.Server, key string) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		srv.HandleHTTP(w, r.WithContext(mcp.WithClientIdentity(r.Context(), mcp.ClientIdentity{Key: key, Name: key})))
	}))
	t.Cleanup(ts.Close)
	req, _ := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	sid := resp.Header.Get("Mcp-Session-Id")
	if sid == "" {
		t.Fatalf("initialize returned no session (status %d)", resp.StatusCode)
	}
	return sid
}

func TestRefuseAgent(t *testing.T) {
	srv := mcp.NewServer(zap.NewNop())
	sid := openSessionAs(t, srv, "key:a")
	if key, live := srv.SessionClientKey(sid); !live || key.Key != "key:a" {
		t.Fatalf("session key = %+v, %v", key, live)
	}
	h := &serve.Harness{Server: srv}
	on := func(path, session string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		if session != "" {
			r.Header.Set("Mcp-Session-Id", session)
		}
		return r
	}
	for name, tc := range map[string]struct {
		req     *http.Request
		key     string
		require bool
		want    string
	}{
		"same key on its session":        {on("/mcp", sid), "key:a", false, ""},
		"another key on the session":     {on("/mcp", sid), "key:b", false, "session_key_mismatch"},
		"admin token on the session":     {on("/mcp", sid), "admin", false, "session_key_mismatch"},
		"a session that is not live":     {on("/mcp", "gone"), "key:b", false, ""},
		"a new session":                  {on("/mcp", ""), "key:b", false, ""},
		"admin as an agent, required":    {on("/mcp", ""), "admin", true, "client_key_required"},
		"admin on the gateway, required": {on("/tools/v1/call", ""), "admin", true, "client_key_required"},
		"admin on metrics, required":     {httptest.NewRequest(http.MethodGet, "/metrics", nil), "admin", true, ""},
		"a key, required":                {on("/mcp", ""), "key:b", true, ""},
	} {
		h.RequireClientKey = tc.require
		if got := refuseAgent(h, tc.req, mcp.ClientIdentity{Key: tc.key}); got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

func TestInboundAuthRequiresClientKey(t *testing.T) {
	reached := 0
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { reached++; w.WriteHeader(http.StatusNoContent) })
	h := inboundAuth("s3cret", &serve.Harness{RequireClientKey: true}, next)
	for path, want := range map[string]int{"/tools/v1/call": http.StatusUnauthorized, "/mcp": http.StatusUnauthorized, "/metrics": http.StatusNoContent} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		req.Header.Set("Authorization", "Bearer s3cret")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Errorf("admin token on %s = %d, want %d", path, rec.Code, want)
		}
	}
	if reached != 1 {
		t.Errorf("reached the handler %d times, want once (metrics)", reached)
	}
}
