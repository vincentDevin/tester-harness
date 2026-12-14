package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/catalogue"
	"tester-harness/internal/events"
)

func TestHealthAndRouting(t *testing.T) {
	h := New(Deps{}).Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "ok") {
		t.Fatalf("health = %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/mcp-connections", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "items") {
		t.Fatalf("mcp-connections = %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/nope", nil))
	if rec.Code != 404 {
		t.Errorf("unknown route = %d, want 404", rec.Code)
	}

	// read-only: a mutating method on a GET route is rejected.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/engagements", nil))
	if rec.Code != 405 {
		t.Errorf("POST /api/engagements = %d, want 405", rec.Code)
	}
}

func TestOSINTAndResearchRouting(t *testing.T) {
	h := New(Deps{}).Handler() // nil stores: the new handlers must stay nil-tolerant

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/engagements/1/osint-assets", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "items") {
		t.Errorf("osint-assets (nil store) = %d %s, want 200 with items", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/engagements/1/research", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "asset_counts") {
		t.Errorf("research (nil store) = %d %s, want 200 with asset_counts", rec.Code, rec.Body.String())
	}

	// A non-numeric engagement id is a clean 400, never a panic.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/engagements/abc/research", nil))
	if rec.Code != http.StatusBadRequest {
		t.Errorf("research (bad id) = %d, want 400", rec.Code)
	}
}

func TestExploitsAndPayloadsRouting(t *testing.T) {
	h := New(Deps{}).Handler() // nil stores: the new handlers must stay nil-tolerant

	for _, path := range []string{"/api/payloads", "/api/exploits", "/api/exploits/search"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != 200 {
			t.Errorf("GET %s = %d, want 200 (nil-store tolerant)", path, rec.Code)
		}
	}
	for _, path := range []string{"/api/payloads", "/api/exploits/search"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if !strings.Contains(rec.Body.String(), "items") {
			t.Errorf("GET %s body missing items: %s", path, rec.Body.String())
		}
	}
	// attempt-by-id with no store wired must be a clean 503, never a panic.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/exploits/attempts/1", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("attempt get (no store) = %d, want 503", rec.Code)
	}
}

func TestExploitEntriesDTO(t *testing.T) {
	when := time.Date(2026, 3, 12, 0, 0, 0, 0, time.UTC)
	got := exploitEntriesDTO([]catalogue.Entry{{
		Catalogue: "lab-research", CatalogueVersion: "1", Module: "redis/x", Name: "Redis X",
		DisclosureDate: &when, Rank: 400, Platform: "linux", SupportsCheck: true,
		ATTCKTechniqueIDs: []string{"T1499"}, Ports: []int{6379},
		CVEs: nil, EDBIDs: nil, // must serialize as [] not null for the frontend
	}})
	if len(got) != 1 {
		t.Fatalf("len = %d, want 1", len(got))
	}
	e := got[0]
	if e.Module != "redis/x" || e.Rank != 400 || e.Platform != "linux" || !e.SupportsCheck {
		t.Errorf("fields not mapped: %+v", e)
	}
	if e.CVEs == nil || e.EDBIDs == nil {
		t.Error("nil slices must become empty, not nil (JSON must be [] not null)")
	}
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	s := string(b)
	for _, want := range []string{`"catalogue"`, `"catalogue_version"`, `"attck_technique_ids"`, `"supports_check"`, `"cves":[]`} {
		if !strings.Contains(s, want) {
			t.Errorf("DTO JSON missing %s in %s", want, s)
		}
	}
}

func TestActivityStreamReplaysRecent(t *testing.T) {
	bus := events.NewMemBusWithDrain(nil, 50, events.DrainConfig{}, zap.NewNop())
	bus.Publish(events.ActivityEvent{Type: "tool_call", Source: "mcp", ToolName: "nmap"})
	a := New(Deps{Bus: bus})

	ctx, cancel := context.WithCancel(context.Background())
	req := httptest.NewRequest(http.MethodGet, "/api/activity/stream", nil).WithContext(ctx)
	rec := httptest.NewRecorder()

	done := make(chan struct{})
	go func() { a.activityStream(rec, req); close(done) }()
	time.Sleep(100 * time.Millisecond) // let the replay write
	cancel()
	<-done

	if ct := rec.Header().Get("Content-Type"); ct != "text/event-stream" {
		t.Errorf("content-type = %q, want text/event-stream", ct)
	}
	body := rec.Body.String()
	if !strings.Contains(body, "data: ") || !strings.Contains(body, "nmap") {
		t.Errorf("stream should replay the recent event, got:\n%s", body)
	}
}
