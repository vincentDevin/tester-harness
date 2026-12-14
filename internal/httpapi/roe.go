package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/roe"
	"tester-harness/internal/roe/preset"
	"tester-harness/internal/signoff"
)

// engagementRoE returns the engagement's Rules of Engagement: the signed
// version in force, the open draft, and every version newest first.
func (a *API) engagementRoE(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.RoEs == nil {
		writeErr(w, http.StatusServiceUnavailable, "rules of engagement need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	versions, err := a.d.RoEs.Versions(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{"current": nil, "draft": nil, "versions": versions}
	for _, v := range versions {
		switch v.Status {
		case pgdb.RoESigned:
			resp["current"] = v
		case pgdb.RoEDraft:
			resp["draft"] = v
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

type roeDraftRequest struct {
	Document  json.RawMessage `json:"document"`
	Narrative string          `json:"narrative"`
}

// engagementRoEDraft writes the engagement's open draft on the operator's
// behalf (the agent drafts with propose_roe).
func (a *API) engagementRoEDraft(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	var req roeDraftRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.RoEs == nil {
		writeErr(w, http.StatusServiceUnavailable, "rules of engagement need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	draft, err := a.d.RoEs.SaveDraft(ctx, id, req.Document, req.Narrative, "operator")
	if err != nil {
		writeRoEErr(w, err)
		return
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeRoEDrafted, EngagementID: id,
		Title:   fmt.Sprintf("Rules of Engagement v%d drafted by the operator", draft.Version),
		Payload: map[string]any{"roe_id": draft.ID, "version": draft.Version, "drafted_by": "operator"},
	})
	writeJSON(w, http.StatusOK, draft)
}

type prepareSignoffRequest struct {
	Operator    string `json:"operator"`
	KeyID       string `json:"key_id"`
	Attestation string `json:"attestation"`
}

// engagementRoESignoffPrepare returns the statement an operator signs, with
// their own key, to put the engagement's open draft in force.
func (a *API) engagementRoESignoffPrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	var req prepareSignoffRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.RoEs == nil {
		writeErr(w, http.StatusServiceUnavailable, "rules of engagement need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.RoEs.PrepareSignoff(ctx, pgdb.PrepareRoESignoffInput{
		EngagementID: id, Operator: req.Operator, KeyID: req.KeyID, Attestation: req.Attestation,
	})
	if err != nil {
		writeRoEErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(p.Canonical),
		"statement_sha256": p.SHA256,
		"payload_type":     attest.PayloadType,
		"summary":          p.Summary,
	})
}

// signRoERequest is a signed statement envelope, or the legacy typed name.
type signRoERequest struct {
	Envelope    *attest.Envelope `json:"envelope"`
	SignedBy    string           `json:"signed_by"`
	Attestation string           `json:"attestation"`
}

// engagementRoESign signs the engagement's open draft and puts it in force.
func (a *API) engagementRoESign(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	var req signRoERequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Envelope != nil && (req.SignedBy != "" || req.Attestation != "") {
		writeErr(w, http.StatusBadRequest, "send either a signed envelope or signed_by and attestation, not both")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	out, err := a.d.RoESigner.Sign(ctx, id, signoff.SignInput{Envelope: req.Envelope, SignedBy: req.SignedBy, Attestation: req.Attestation})
	if err != nil {
		writeRoEErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"roe": out.RoE, "superseded": out.Superseded, "engagement": out.Engagement,
		"activated": out.Activated, "rules": out.Rules, "signoff": out.Signoff,
	})
}

// engagementSignoffs lists the engagement's stored operator signatures.
func (a *API) engagementSignoffs(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Signoffs == nil {
		writeErr(w, http.StatusServiceUnavailable, "signoffs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	list, err := a.d.Signoffs.ListForEngagement(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, list)
}

// engagementRoEFit checks a draft's scope against the engagement's client
// authorization, as signing will, so an entry that reaches outside it is
// flagged before anyone signs. It stores nothing.
func (a *API) engagementRoEFit(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	var req struct {
		Scope json.RawMessage `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.RoEs == nil {
		writeErr(w, http.StatusServiceUnavailable, "rules of engagement need Postgres")
		return
	}
	scope, err := roe.Document{Scope: req.Scope}.ParsedScope()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	fit, err := a.d.RoEs.FitAuthorization(ctx, id, scope)
	if err != nil {
		writeRoEErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, fit)
}

func writeRoEErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, roe.ErrInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, pgdb.ErrSignoffRefused):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, pgdb.ErrSignoffStale):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, pgdb.ErrEngagementFinished):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, signoff.ErrUnavailable):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (a *API) roePresets(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"items": preset.All()})
}
