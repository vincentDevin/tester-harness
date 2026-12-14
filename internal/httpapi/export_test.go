package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestActivityExportNilStore(t *testing.T) {
	a := &API{d: Deps{}}
	for _, path := range []string{
		"/api/activity/export",
		"/api/activity/export?format=csv",
		"/api/activity/export?format=ndjson&source=mcp&limit=5",
	} {
		rec := httptest.NewRecorder()
		a.activityExport(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want 503", path, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "unavailable") {
			t.Errorf("GET %s body = %s", path, rec.Body.String())
		}
	}
}

func TestActivityExportHeaderColumns(t *testing.T) {
	want := "id,created_at,type,source,conn_id,tool_name,status,duration_ms,engagement_id,target_id,severity,title"
	if got := strings.Join(activityExportHeader, ","); got != want {
		t.Errorf("csv header = %q, want %q", got, want)
	}
}
