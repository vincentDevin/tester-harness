package toolgateway

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

type fakeEngagements struct {
	eng pgdb.Engagement
	err error
}

func (f fakeEngagements) Get(_ context.Context, id int64) (pgdb.Engagement, error) {
	if f.err != nil {
		return pgdb.Engagement{}, f.err
	}
	if f.eng.ID != id {
		return pgdb.Engagement{}, fmt.Errorf("engagement %d %w", id, pgdb.ErrNotFound)
	}
	return f.eng, nil
}

// probeGateway registers a "probe" tool that reports the engagement id and
// scope bound on its context, and counts how often it ran.
func probeGateway(t *testing.T, lookup engagementLookup) (http.Handler, *atomic.Int32) {
	t.Helper()
	var calls atomic.Int32
	s := mcp.NewServer(zap.NewNop())
	s.RegisterTool(
		toolapi.Tool{Name: "probe", Description: "reports the bound scope"},
		func(ctx context.Context, _ map[string]any) (*toolapi.ToolResult, error) {
			calls.Add(1)
			sc, engID := sandbox.ScopeFromContext(ctx)
			text := fmt.Sprintf("eng=%d hosts=%s", engID, strings.Join(sc.Hostnames, ","))
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: text}}}, nil
		},
	)
	g := &Gateway{server: s, engagements: lookup, logger: zap.NewNop()}
	return g.Handler(), &calls
}

func TestGatewayEngagementBinding(t *testing.T) {
	scoped := pgdb.Engagement{ID: 7, Target: "app.example.com", TargetID: testTargetID(1), Scope: json.RawMessage(`{"hostnames":["app.example.com"]}`)}
	unscoped := pgdb.Engagement{ID: 8, Target: "198.51.100.10", TargetID: testTargetID(2), Scope: json.RawMessage(`null`)}
	malformed := pgdb.Engagement{ID: 9, TargetID: testTargetID(3), Scope: json.RawMessage(`{"hostnames":`)}

	cases := []struct {
		name     string
		lookup   engagementLookup
		path     string
		body     string
		wantCode int
		wantText string
		wantRan  bool
	}{
		{"no engagement leaves ctx unbound", fakeEngagements{eng: scoped}, "/tools/v1/tool/probe", `{}`, 200, "eng=0 hosts=", true},
		{"query engagement binds scope", fakeEngagements{eng: scoped}, "/tools/v1/tool/probe?engagement_id=7", `{}`, 200, "eng=7 hosts=app.example.com", true},
		{"body engagement binds scope", fakeEngagements{eng: scoped}, "/tools/v1/call", `{"name":"probe","engagement_id":7}`, 200, "eng=7 hosts=app.example.com", true},
		{"null scope binds an empty scope", fakeEngagements{eng: unscoped}, "/tools/v1/tool/probe?engagement_id=8", `{}`, 200, "eng=8 hosts=", true},
		{"unknown engagement is 404", fakeEngagements{eng: scoped}, "/tools/v1/tool/probe?engagement_id=99", `{}`, 404, "not found", false},
		{"unknown engagement in body is 404", fakeEngagements{eng: scoped}, "/tools/v1/call", `{"name":"probe","engagement_id":99}`, 404, "not found", false},
		{"store error is 503", fakeEngagements{err: errors.New("db down")}, "/tools/v1/tool/probe?engagement_id=7", `{}`, 503, "cannot load engagement 7", false},
		{"malformed scope is 500", fakeEngagements{eng: malformed}, "/tools/v1/tool/probe?engagement_id=9", `{}`, 500, "scope is malformed", false},
		{"no store with engagement is 503", nil, "/tools/v1/tool/probe?engagement_id=7", `{}`, 503, "engagement store unavailable", false},
		{"non-numeric engagement_id is 400", fakeEngagements{eng: scoped}, "/tools/v1/tool/probe?engagement_id=abc", `{}`, 400, "invalid engagement_id", false},
		{"negative engagement_id is 400", fakeEngagements{eng: scoped}, "/tools/v1/call", `{"name":"probe","engagement_id":-3}`, 400, "invalid engagement_id", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, calls := probeGateway(t, tc.lookup)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
			if rec.Code != tc.wantCode {
				t.Fatalf("code = %d, want %d (body %s)", rec.Code, tc.wantCode, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), tc.wantText) {
				t.Errorf("body %q does not contain %q", rec.Body.String(), tc.wantText)
			}
			if ran := calls.Load() > 0; ran != tc.wantRan {
				t.Errorf("tool ran = %v, want %v", ran, tc.wantRan)
			}
		})
	}
}

func TestNewNilStoreAndLogger(t *testing.T) {
	g := New(mcp.NewServer(zap.NewNop()), nil, nil, nil)
	if g.engagements != nil {
		t.Fatal("a nil *Engagements must leave the lookup nil so binding fails closed")
	}
	if g.logger == nil {
		t.Fatal("nil logger must be replaced")
	}
}

func TestNewKeepsStore(t *testing.T) {
	g := New(mcp.NewServer(zap.NewNop()), new(pgdb.Engagements), nil, zap.NewNop())
	if g.engagements == nil {
		t.Fatal("a non-nil store must be kept")
	}
}

func TestGatewayRejectsBadRequests(t *testing.T) {
	cases := []struct {
		name, path, body, want string
	}{
		{"generic bad JSON", "/tools/v1/call", `{`, "invalid JSON body"},
		{"generic missing name", "/tools/v1/call", `{"arguments":{}}`, "missing `name`"},
		{"named bad JSON", "/tools/v1/tool/probe", `[1,2]`, "expected an arguments object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, calls := probeGateway(t, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body)))
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("code = %d, want 400", rec.Code)
			}
			if !strings.Contains(rec.Body.String(), tc.want) {
				t.Errorf("body %q does not contain %q", rec.Body.String(), tc.want)
			}
			if calls.Load() != 0 {
				t.Error("tool must not run on a bad request")
			}
		})
	}
}

func TestDescriptionFallbacks(t *testing.T) {
	if got := descOf(toolapi.Tool{Name: "t", ShortDescription: "short"}); got != "short" {
		t.Errorf("descOf fallback = %q", got)
	}
	if got := shortOf(toolapi.Tool{Name: "t"}); got != "t" {
		t.Errorf("shortOf fallback = %q", got)
	}
	if got := shortOf(toolapi.Tool{Name: "t", ShortDescription: "s"}); got != "s" {
		t.Errorf("shortOf = %q", got)
	}
}

func TestGatewayCallsAppearAsOneConnectionPerClient(t *testing.T) {
	s := mcp.NewServer(zap.NewNop())
	s.RegisterTool(toolapi.Tool{Name: "probe"}, func(context.Context, map[string]any) (*toolapi.ToolResult, error) {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "ok"}}}, nil
	})
	h := (&Gateway{server: s, logger: zap.NewNop()}).Handler()
	call := func(id mcp.ClientIdentity) {
		req := httptest.NewRequest(http.MethodPost, "/tools/v1/tool/probe", strings.NewReader(`{}`))
		req = req.WithContext(mcp.WithClientIdentity(req.Context(), id))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("call = %d %s", rec.Code, rec.Body.String())
		}
	}
	call(mcp.ClientIdentity{Key: "key:1", Name: "ci-bot"})
	call(mcp.ClientIdentity{Key: "key:1", Name: "ci-bot"})
	call(mcp.ClientIdentity{Key: "admin"})

	conns := map[string]mcp.ConnectionInfo{}
	for _, c := range s.ListConnections() {
		conns[c.ID] = c
	}
	if len(conns) != 2 {
		t.Fatalf("connections = %d, want 2 (one per credential)", len(conns))
	}
	bot := conns["rest_gateway:key:1"]
	if bot.ToolCalls != 2 || bot.ClientName != "ci-bot" || bot.Transport != "rest_gateway" {
		t.Errorf("ci-bot connection = %+v", bot)
	}
}

func testTargetID(n byte) uuid.NullUUID {
	return uuid.NullUUID{UUID: uuid.UUID{15: n}, Valid: true}
}
