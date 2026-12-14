package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAlertsListNilStore(t *testing.T) {
	a := &API{d: Deps{}}
	rec := httptest.NewRecorder()
	a.alertsList(rec, httptest.NewRequest(http.MethodGet, "/api/alerts/webhooks", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items":[]`) {
		t.Fatalf("list (nil store) = %d %s", rec.Code, rec.Body.String())
	}
}

func TestAlertsCreateValidation(t *testing.T) {
	a := &API{d: Deps{}}
	cases := []struct {
		name string
		body string
		want int
	}{
		{"bad json", `{not json`, http.StatusBadRequest},
		{"missing name", `{"url":"https://example.test/hook"}`, http.StatusBadRequest},
		{"missing url", `{"name":"x"}`, http.StatusBadRequest},
		{"nil store", `{"name":"x","url":"https://example.test/hook"}`, http.StatusServiceUnavailable},
		{"legacy json format", `{"name":"x","url":"https://example.test/hook","format":"json"}`, http.StatusServiceUnavailable},
		{"syslog as format", `{"name":"x","url":"syslog+udp://192.0.2.5:514","format":"syslog"}`, http.StatusBadRequest},
		{"unknown format", `{"name":"x","url":"https://example.test/hook","format":"xml"}`, http.StatusBadRequest},
		{"discord over syslog", `{"name":"x","url":"syslog+tls://192.0.2.5:6514","format":"discord"}`, http.StatusBadRequest},
		{"bare udp scheme", `{"name":"x","url":"udp://192.0.2.5:514"}`, http.StatusBadRequest},
	}
	for _, c := range cases {
		rec := httptest.NewRecorder()
		a.alertsCreate(rec, httptest.NewRequest(http.MethodPost, "/api/alerts/webhooks", strings.NewReader(c.body)))
		if rec.Code != c.want {
			t.Errorf("%s: code = %d, want %d (%s)", c.name, rec.Code, c.want, rec.Body.String())
		}
	}
}

func TestAlertsUpdateDeleteGraceful(t *testing.T) {
	a := &API{d: Deps{}}

	req := httptest.NewRequest(http.MethodPut, "/api/alerts/webhooks/abc", strings.NewReader(`{bad`))
	req.SetPathValue("id", "abc")
	rec := httptest.NewRecorder()
	a.alertsUpdate(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("update bad json = %d, want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPut, "/api/alerts/webhooks/", strings.NewReader(`{}`))
	rec = httptest.NewRecorder()
	a.alertsUpdate(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("update empty id = %d, want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPut, "/api/alerts/webhooks/abc", strings.NewReader(`{"name":"x","url":"https://hooks.example.com/x"}`))
	req.SetPathValue("id", "abc")
	rec = httptest.NewRecorder()
	a.alertsUpdate(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("update nil store = %d, want 503", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/alerts/webhooks/", nil)
	rec = httptest.NewRecorder()
	a.alertsDelete(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("delete empty id = %d, want 400", rec.Code)
	}

	req = httptest.NewRequest(http.MethodDelete, "/api/alerts/webhooks/abc", nil)
	req.SetPathValue("id", "abc")
	rec = httptest.NewRecorder()
	a.alertsDelete(rec, req)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("delete nil store = %d, want 503", rec.Code)
	}
}
