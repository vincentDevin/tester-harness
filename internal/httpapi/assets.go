package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"github.com/google/uuid"

	"tester-harness/internal/assets"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// --- operator-declared asset classes (no agent tool writes them) ---

type assetClassesRequest struct {
	Classes []assets.Class `json:"classes"`
	By      string         `json:"by"`
}

func (a *API) engagementAssetsGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.AssetClasses == nil {
		writeErr(w, http.StatusServiceUnavailable, "asset classes need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rows, err := a.d.AssetClasses.ForEngagement(ctx, id)
	writeAssetClasses(w, rows, err)
}

// engagementAssetsPut replaces the engagement's operator-declared classes.
func (a *API) engagementAssetsPut(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	req, okBody := a.decodeAssetClasses(w, r, ok, "invalid engagement id")
	if !okBody {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rows, err := a.d.AssetClasses.ReplaceForEngagement(ctx, id, req.Classes)
	if err == nil {
		a.publishAssetClasses(id, "", len(req.Classes), req.By)
	}
	writeAssetClasses(w, rows, err)
}

func (a *API) targetAssetsGet(w http.ResponseWriter, r *http.Request) {
	id, err := uuid.Parse(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid target id")
		return
	}
	if a.d.AssetClasses == nil {
		writeErr(w, http.StatusServiceUnavailable, "asset classes need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rows, err := a.d.AssetClasses.ForTarget(ctx, id)
	writeAssetClasses(w, rows, err)
}

// targetAssetsPut replaces the target's classes, which hold for every
// engagement on it.
func (a *API) targetAssetsPut(w http.ResponseWriter, r *http.Request) {
	id, perr := uuid.Parse(r.PathValue("id"))
	req, ok := a.decodeAssetClasses(w, r, perr == nil, "invalid target id")
	if !ok {
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rows, err := a.d.AssetClasses.ReplaceForTarget(ctx, id, req.Classes)
	if err == nil {
		a.publishAssetClasses(0, id.String(), len(req.Classes), req.By)
	}
	writeAssetClasses(w, rows, err)
}

// decodeAssetClasses reads a replace request, answering for itself when it
// cannot be served.
func (a *API) decodeAssetClasses(w http.ResponseWriter, r *http.Request, idOK bool, badID string) (assetClassesRequest, bool) {
	var req assetClassesRequest
	switch {
	case !idOK:
		writeErr(w, http.StatusBadRequest, badID)
	case json.NewDecoder(r.Body).Decode(&req) != nil:
		writeErr(w, http.StatusBadRequest, `body must be {"classes": [{match, criticality, data_classes, availability_sensitive, note}], "by": "..."}`)
	case a.d.AssetClasses == nil:
		writeErr(w, http.StatusServiceUnavailable, "asset classes need Postgres")
	default:
		return req, true
	}
	return req, false
}

func (a *API) publishAssetClasses(engagementID int64, targetID string, count int, by string) {
	title := fmt.Sprintf("Asset classes of target %s replaced", targetID)
	if engagementID != 0 {
		title = fmt.Sprintf("Asset classes of engagement %d replaced", engagementID)
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeAssetClassesChanged, EngagementID: engagementID, TargetID: targetID, Title: title,
		Payload: map[string]any{"count": count, "by": actorOr(by)},
	})
}

func actorOr(by string) string {
	if by == "" {
		return "operator"
	}
	return by
}

func writeAssetClasses(w http.ResponseWriter, rows []pgdb.AssetClass, err error) {
	switch {
	case err == nil:
		if rows == nil {
			rows = []pgdb.AssetClass{}
		}
		writeJSON(w, http.StatusOK, map[string]any{"items": rows})
	case errors.Is(err, pgdb.ErrInvalidAssetClass):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, pgdb.ErrEngagementFinished):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeStoreErr(w, err)
	}
}
