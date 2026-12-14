package httpapi

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"tester-harness/internal/accountability"
)

func TestAccountabilityFloorIsReadOnlyAndImmutable(t *testing.T) {
	rec := get(New(Deps{}).Handler(), "/api/accountability/floor")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/accountability/floor = %d %s", rec.Code, rec.Body)
	}
	var got accountability.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.Immutable || !got.Enforced || len(got.Components) != len(accountability.Components()) {
		t.Fatalf("floor status = %+v", got)
	}
	for _, c := range got.Components {
		if !c.Enforced || c.Configurable || c.Code == "" || c.Tests == "" {
			t.Errorf("component %+v is not enforced and immutable with code/test pointers", c)
		}
	}
	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := httptest.NewRecorder()
		New(Deps{}).Handler().ServeHTTP(rec, httptest.NewRequest(method, "/api/accountability/floor", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s /api/accountability/floor = %d, want 405", method, rec.Code)
		}
	}
}
