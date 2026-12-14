package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

func TestAssetClassesAPI(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	f.h = New(Deps{Engagements: f.eng, Bus: f.bus, Loc: time.UTC, AssetClasses: pgdb.NewAssetClasses(f.pool)}).Handler()
	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "assets", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	engPath := fmt.Sprintf("/api/engagements/%d/assets", eng.ID)
	tgtPath := fmt.Sprintf("/api/targets/%s/assets", eng.TargetID.UUID)
	items := func(path string) []pgdb.AssetClass {
		t.Helper()
		rec := call(f.h, http.MethodGet, path, "")
		var out struct{ Items []pgdb.AssetClass }
		if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &out) != nil {
			t.Fatalf("GET %s = %d %s", path, rec.Code, rec.Body)
		}
		return out.Items
	}
	if got := items(engPath); len(got) != 0 {
		t.Errorf("no classes yet = %v", got)
	}

	jewel := `{"classes":[{"match":{"hostnames":["db.example.com"]},"criticality":"crown_jewel","data_classes":["pci"],"note":"card data"}],"by":"alice"}`
	if rec := f.put(tgtPath, jewel); rec.Code != http.StatusOK {
		t.Fatalf("PUT target classes = %d %s", rec.Code, rec.Body)
	}
	if rec := f.put(engPath, `{"classes":[{"match":{"hostnames":[".example.com"]},"criticality":"high"}]}`); rec.Code != http.StatusOK {
		t.Fatalf("PUT engagement classes = %d %s", rec.Code, rec.Body)
	}
	got := items(engPath)
	if len(got) != 2 || got[0].Criticality != "high" || got[1].Criticality != "crown_jewel" || got[1].Note != "card data" {
		t.Errorf("classes in force = %+v", got)
	}
	if got := items(tgtPath); len(got) != 1 {
		t.Errorf("target classes = %+v", got)
	}
	evs := f.bus.Recent(events.Filter{Type: events.TypeAssetClassesChanged})
	if len(evs) != 2 {
		t.Fatalf("asset_classes_changed events = %+v", evs)
	}
	for _, ev := range evs {
		switch {
		case ev.EngagementID == eng.ID && ev.Payload["by"] == "operator":
		case ev.TargetID == eng.TargetID.UUID.String() && ev.Payload["by"] == "alice" && ev.Payload["count"] == 1:
		default:
			t.Errorf("unexpected event %+v", ev)
		}
	}

	for name, tc := range map[string]struct {
		method, path, body string
		code               int
		want               string
	}{
		"bad engagement id":     {http.MethodGet, "/api/engagements/x/assets", "", http.StatusBadRequest, "invalid engagement id"},
		"bad target id":         {http.MethodGet, "/api/targets/x/assets", "", http.StatusBadRequest, "invalid target id"},
		"put bad engagement id": {http.MethodPut, "/api/engagements/x/assets", `{}`, http.StatusBadRequest, "invalid engagement id"},
		"put bad target id":     {http.MethodPut, "/api/targets/x/assets", `{}`, http.StatusBadRequest, "invalid target id"},
		"broken body":           {http.MethodPut, engPath, `{`, http.StatusBadRequest, "body must be"},
		"invalid class":         {http.MethodPut, engPath, `{"classes":[{"match":{"hostnames":["x"]},"criticality":"vital"}]}`, http.StatusBadRequest, "vital"},
		"unknown engagement":    {http.MethodGet, "/api/engagements/999999/assets", "", http.StatusNotFound, "not found"},
		"unknown target":        {http.MethodPut, "/api/targets/00000000-0000-0000-0000-000000000001/assets", `{"classes":[]}`, http.StatusNotFound, "not found"},
	} {
		if rec := call(f.h, tc.method, tc.path, tc.body); rec.Code != tc.code || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s = %d %s, want %d %q", name, rec.Code, rec.Body, tc.code, tc.want)
		}
	}
	if _, err := f.eng.Finish(f.ctx, eng.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if rec := f.put(engPath, `{"classes":[]}`); rec.Code != http.StatusConflict {
		t.Errorf("PUT on a finished engagement = %d, want 409", rec.Code)
	}
}

func TestAssetClassesWithoutPostgres(t *testing.T) {
	h := New(Deps{}).Handler()
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/api/engagements/1/assets"},
		{http.MethodPut, "/api/engagements/1/assets"},
		{http.MethodGet, "/api/targets/00000000-0000-0000-0000-000000000001/assets"},
		{http.MethodPut, "/api/targets/00000000-0000-0000-0000-000000000001/assets"},
	} {
		if rec := call(h, tc.method, tc.path, `{"classes":[]}`); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("%s %s = %d, want 503", tc.method, tc.path, rec.Code)
		}
	}
}
