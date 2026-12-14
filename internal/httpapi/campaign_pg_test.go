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

func TestEngagementCampaignAPI(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	roes := pgdb.NewRoEs(f.pool)
	f.h = New(Deps{Engagements: f.eng, Bus: f.bus, Loc: time.UTC, Campaign: pgdb.NewCampaignTechniques(f.pool),
		Attempts: pgdb.NewExploitAttempts(f.pool), Detections: pgdb.NewDetectionResults(f.pool)}).Handler()
	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "campaign", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/engagements/%d/campaign", eng.ID)
	techniques := func(body []byte) []string {
		var out struct{ Items []pgdb.CampaignTechnique }
		_ = json.Unmarshal(body, &out)
		ids := make([]string, len(out.Items))
		for i, c := range out.Items {
			ids[i] = c.ATTCKTechniqueID
		}
		return ids
	}
	rec := f.put(path, `[{"technique":"t1190","rationale":"public app"},{"technique":"T1110.001"}]`)
	if got := techniques(rec.Body.Bytes()); rec.Code != http.StatusOK || len(got) != 2 {
		t.Fatalf("set campaign = %d %s", rec.Code, rec.Body)
	}
	rec = f.put(path, `[{"technique":"T1190"}]`)
	if got := techniques(rec.Body.Bytes()); rec.Code != http.StatusOK || len(got) != 1 || got[0] != "T1190" {
		t.Fatalf("narrow campaign = %d %s", rec.Code, rec.Body)
	}
	if ev := f.bus.Recent(events.Filter{Type: events.TypeCampaignChanged}); len(ev) != 2 || ev[1].Payload["count"] != 1 {
		t.Errorf("campaign_changed events = %+v", ev)
	}

	cov := call(f.h, http.MethodGet, fmt.Sprintf("/api/engagements/%d/coverage", eng.ID), "")
	var g struct {
		Techniques []struct {
			ID      string
			Planned bool
		}
		Summary struct {
			Planned             int `json:"planned"`
			PlannedNotAttempted int `json:"planned_not_attempted"`
		}
	}
	if err := json.Unmarshal(cov.Body.Bytes(), &g); err != nil || len(g.Techniques) != 1 || !g.Techniques[0].Planned || g.Summary.Planned != 1 || g.Summary.PlannedNotAttempted != 1 {
		t.Errorf("coverage = %d %s", cov.Code, cov.Body)
	}

	for name, tc := range map[string]struct {
		path, body string
		code       int
	}{
		"bad id":             {"/api/engagements/x/campaign", `[]`, http.StatusBadRequest},
		"not a list":         {path, `{"technique":"T1190"}`, http.StatusBadRequest},
		"unknown technique":  {path, `[{"technique":"T9999"}]`, http.StatusBadRequest},
		"no technique":       {path, `[{"rationale":"x"}]`, http.StatusBadRequest},
		"unknown engagement": {"/api/engagements/999999/campaign", `[]`, http.StatusNotFound},
	} {
		if rec := f.put(tc.path, tc.body); rec.Code != tc.code {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, tc.code)
		}
	}

	if _, err := roes.SaveDraft(f.ctx, eng.ID, []byte(`{"scope":{"hostnames":["app.example.com"]}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := roes.Sign(f.ctx, pgdb.SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"}); err != nil {
		t.Fatal(err)
	}
	if rec := f.put(path, `[]`); rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "amend") {
		t.Errorf("set campaign under a signed RoE = %d %s", rec.Code, rec.Body)
	}
	done, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "done", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.eng.Finish(f.ctx, done.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if rec := f.put(fmt.Sprintf("/api/engagements/%d/campaign", done.ID), `[]`); rec.Code != http.StatusConflict {
		t.Errorf("set campaign on a finished engagement = %d", rec.Code)
	}
	if rec := call(New(Deps{}).Handler(), http.MethodPut, path, `[]`); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without Postgres = %d", rec.Code)
	}
}
