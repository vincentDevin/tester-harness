package httpapi

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"tester-harness/internal/attck"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/roe"
)

// engagementCampaignPut sets the campaign of an engagement with no signed
// Rules of Engagement. Once one is in force, the plan changes only through a
// new signed version.
func (a *API) engagementCampaignPut(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	var plan []roe.CampaignEntry
	if err := json.NewDecoder(r.Body).Decode(&plan); err != nil {
		writeErr(w, http.StatusBadRequest, `body must be [{"technique": "T1190", "rationale": "..."}]`)
		return
	}
	want := make(map[string]string, len(plan))
	for i, c := range plan {
		tid, err := attck.Validate(c.Technique)
		if err != nil || tid == "" {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("[%d]: %v", i, orNoTechnique(err)))
			return
		}
		want[tid] = strings.TrimSpace(c.Rationale)
	}
	if a.d.Campaign == nil || a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "campaigns need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	eng, err := a.d.Engagements.Get(ctx, id)
	switch {
	case err != nil:
		writeStoreErr(w, err)
		return
	case eng.CurrentRoEID != nil:
		writeErr(w, http.StatusConflict, "signed Rules of Engagement are in force: amend them to change the campaign")
		return
	case eng.FinishedAt != nil:
		writeErr(w, http.StatusConflict, fmt.Sprintf("engagement %d is %s", id, eng.Status))
		return
	}
	current, err := a.d.Campaign.List(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for _, c := range current {
		if _, keep := want[c.ATTCKTechniqueID]; !keep {
			if err := a.d.Campaign.Remove(ctx, id, c.ATTCKTechniqueID); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	for tid, why := range want {
		if _, err := a.d.Campaign.Add(ctx, id, []string{tid}, why, "operator"); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	list, err := a.d.Campaign.List(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeCampaignChanged, EngagementID: id, TargetID: eng.TargetIDString(),
		Title:   fmt.Sprintf("Campaign of engagement %d set to %d techniques", id, len(list)),
		Payload: map[string]any{"count": len(list), "techniques": campaignIDs(list)},
	})
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func orNoTechnique(err error) error {
	if err != nil {
		return err
	}
	return fmt.Errorf("no technique given")
}

func campaignIDs(list []pgdb.CampaignTechnique) []string {
	out := make([]string, len(list))
	for i, c := range list {
		out[i] = c.ATTCKTechniqueID
	}
	return out
}
