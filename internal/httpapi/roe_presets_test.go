package httpapi

import (
	"encoding/json"
	"net/http"
	"testing"

	"tester-harness/internal/roe/preset"
)

func TestRoEPresets(t *testing.T) {
	t.Parallel()
	rec := get(New(Deps{}).Handler(), "/api/roe/presets")
	if rec.Code != http.StatusOK {
		t.Fatalf("presets = %d", rec.Code)
	}
	var out struct {
		Items []preset.Preset `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if len(out.Items) == 0 || out.Items[0].Name != preset.DetectionValidation || len(out.Items[0].Document.Tools) == 0 {
		t.Errorf("presets = %+v", out.Items)
	}
}
