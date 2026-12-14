package canary

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func call(t *testing.T, l *Listener, method, target string) int {
	t.Helper()
	rec := httptest.NewRecorder()
	l.ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec.Code
}

func TestListenerRecordsCallbacks(t *testing.T) {
	l := New()
	if l.CalledBack("m1") {
		t.Error("nothing should be observed yet")
	}

	// Path form and query form both record.
	if code := call(t, l, http.MethodGet, "/c/m1"); code != http.StatusNoContent {
		t.Errorf("GET /c/m1 = %d, want 204", code)
	}
	if code := call(t, l, http.MethodPost, "/anything?m=m2"); code != http.StatusNoContent {
		t.Errorf("POST ?m=m2 = %d, want 204", code)
	}
	if !l.CalledBack("m1") || !l.CalledBack("m2") {
		t.Errorf("m1/m2 should be observed: %v", l.Observed())
	}
	if l.CalledBack("never") {
		t.Error("an unseen marker must not read as called back")
	}
	if _, ok := l.SeenAt("m1"); !ok {
		t.Error("SeenAt should report m1")
	}
	if got := l.Observed(); !slices.Equal(got, []string{"m1", "m2"}) {
		t.Errorf("observed = %v, want [m1 m2]", got)
	}
}

func TestListenerRefusesJunk(t *testing.T) {
	l := New()
	// No marker: 404, nothing recorded.
	if code := call(t, l, http.MethodGet, "/c/"); code != http.StatusNotFound {
		t.Errorf("empty marker = %d, want 404", code)
	}
	if code := call(t, l, http.MethodGet, "/health"); code != http.StatusNotFound {
		t.Errorf("no marker = %d, want 404", code)
	}
	// Wrong method: 405.
	if code := call(t, l, http.MethodDelete, "/c/m1"); code != http.StatusMethodNotAllowed {
		t.Errorf("DELETE = %d, want 405", code)
	}
	if len(l.Observed()) != 0 {
		t.Errorf("junk must record nothing: %v", l.Observed())
	}
}
