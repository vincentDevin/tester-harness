package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestMCPSessionsListNilStore(t *testing.T) {
	a := &API{d: Deps{}}
	for _, path := range []string{
		"/api/mcp-sessions",
		"/api/mcp-sessions?live=true&limit=5&offset=2",
		"/api/mcp-sessions?limit=bogus",
	} {
		rec := httptest.NewRecorder()
		a.mcpSessionsList(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s = %d, want 200 (nil-store tolerant)", path, rec.Code)
		}
		var body struct {
			Items []any `json:"items"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("GET %s: bad JSON: %v (%s)", path, err, rec.Body.String())
		}
		if body.Items == nil || len(body.Items) != 0 {
			t.Errorf("GET %s items = %#v, want empty non-nil slice", path, body.Items)
		}
	}
}
