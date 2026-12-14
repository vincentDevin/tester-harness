package toolgateway

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"
)

func newTestGateway(t *testing.T) http.Handler {
	t.Helper()
	s := mcp.NewServer(zap.NewNop())
	s.RegisterTool(
		toolapi.Tool{Name: "echo", Description: "echo back", InputSchema: map[string]interface{}{"type": "object"}},
		func(_ context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "echoed"}}}, nil
		},
	)
	s.RegisterTool(
		toolapi.Tool{Name: "secret", Description: "gated"},
		func(_ context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
			return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: "nope"}}}, nil
		},
	)
	return New(s, nil, nil, zap.NewNop()).Handler()
}

func TestGatewayListTools(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tools/v1/tools", nil))
	if rec.Code != 200 {
		t.Fatalf("list = %d", rec.Code)
	}
	var body struct {
		Tools []struct {
			Name string `json:"name"`
		} `json:"tools"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Count != 2 {
		t.Errorf("count = %d, want 2", body.Count)
	}
}

func TestGatewayListToolsRespectsACL(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/tools/v1/tools", nil)
	req = req.WithContext(mcp.WithDefaultToolACL(req.Context(), []string{"echo"}))
	h.ServeHTTP(rec, req)
	if !strings.Contains(rec.Body.String(), "echo") || strings.Contains(rec.Body.String(), "secret") {
		t.Errorf("ACL [echo] list should show echo only: %s", rec.Body.String())
	}
}

func TestGatewayCallGeneric(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/tools/v1/call", strings.NewReader(`{"name":"echo","arguments":{}}`))
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "echoed") {
		t.Fatalf("call = %d %s", rec.Code, rec.Body.String())
	}
}

func TestGatewayCallNamed(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/tools/v1/tool/echo", strings.NewReader(`{}`))
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "echoed") {
		t.Fatalf("named call = %d %s", rec.Code, rec.Body.String())
	}
}

func TestGatewayCallDeniedByACL(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/tools/v1/call", strings.NewReader(`{"name":"secret","arguments":{}}`))
	req = req.WithContext(mcp.WithDefaultToolACL(req.Context(), []string{"echo"}))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("denied call = %d, want 403 (%s)", rec.Code, rec.Body.String())
	}
}

func TestGatewayCallUnknownTool(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/tools/v1/call", strings.NewReader(`{"name":"does-not-exist"}`))
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("unknown tool = %d, want 400 (%s)", rec.Code, rec.Body.String())
	}
}

func TestGatewayOpenAPI(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tools/v1/openapi.json", nil))
	if rec.Code != 200 {
		t.Fatalf("openapi = %d", rec.Code)
	}
	var doc struct {
		OpenAPI string                 `json:"openapi"`
		Paths   map[string]interface{} `json:"paths"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.OpenAPI == "" {
		t.Error("missing openapi version")
	}
	if _, ok := doc.Paths["/tools/v1/tool/echo"]; !ok {
		t.Errorf("openapi paths missing per-tool operation: %v", doc.Paths)
	}
}

func TestGatewayOpenAITools(t *testing.T) {
	h := newTestGateway(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tools/v1/openai.json", nil))
	if rec.Code != 200 {
		t.Fatalf("openai = %d", rec.Code)
	}
	var doc struct {
		Tools []struct {
			Type     string `json:"type"`
			Function struct {
				Name string `json:"name"`
			} `json:"function"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Tools) != 2 || doc.Tools[0].Type != "function" {
		t.Errorf("openai tools shape wrong: %+v", doc.Tools)
	}
}
