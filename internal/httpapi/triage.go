package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

type triageRequest struct {
	Status   string           `json:"status"`
	Owner    *string          `json:"owner"`
	DueDate  *string          `json:"due_date"`
	Note     string           `json:"note"`
	By       string           `json:"by"`
	Envelope *attest.Envelope `json:"envelope"`
}

// vulnerabilityTriage changes a finding: moves it to a new status, with a
// signed statement prepared at /triage/prepare or by a typed name, and sets
// who fixes it and by when. Setting a finding aside, or reopening one that
// was, must be signed when operator signatures are required.
func (a *API) vulnerabilityTriage(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var req triageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	req.Status, req.By = strings.TrimSpace(req.Status), strings.TrimSpace(req.By)
	assigning := req.Owner != nil || req.DueDate != nil
	switch {
	case req.Status == "" && !assigning:
		writeErr(w, http.StatusBadRequest, "set a status, an owner or a due date")
		return
	case req.Envelope != nil && req.By != "":
		writeErr(w, http.StatusBadRequest, "send either a signed envelope or by, not both")
		return
	case req.Envelope != nil && assigning:
		writeErr(w, http.StatusBadRequest, "a signed envelope moves the status only: set the owner and due date in their own request")
		return
	case req.Envelope == nil && req.By == "":
		writeErr(w, http.StatusBadRequest, "by is required: who is making this decision")
		return
	}
	if a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "findings need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	var evs []pgdb.FindingEvent
	if req.Envelope != nil {
		ev, err := a.d.Engagements.TriageSigned(ctx, id, req.Status, req.Note, *req.Envelope, time.Time{})
		if err != nil {
			writeTriageErr(w, err)
			return
		}
		evs = []pgdb.FindingEvent{ev}
	} else {
		var err error
		evs, err = a.d.Engagements.ChangeFinding(ctx, id, pgdb.FindingChange{Status: req.Status, Owner: req.Owner,
			DueDate: req.DueDate, By: req.By, Note: req.Note, SignatureRequired: a.d.RequireOperatorSignature})
		if errors.Is(err, pgdb.ErrSignatureRequired) {
			writeErr(w, http.StatusForbidden, "The accountability floor requires an operator signature: setting a finding aside, or reopening one, "+
				"must be signed: sign the statement prepared at /triage/prepare with an enrolled operator key")
			return
		}
		if err != nil {
			writeTriageErr(w, err)
			return
		}
	}
	for _, ev := range evs {
		a.publishFindingEvent(ev)
	}
	f, err := a.d.Engagements.GetFinding(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "finding not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding": f, "events": evs})
}

// publishFindingEvent puts an operator's change to a finding on the bus.
func (a *API) publishFindingEvent(ev pgdb.FindingEvent) {
	typ, payload := events.TypeFindingStatusChanged, map[string]any{"finding_id": ev.FindingID, "by": ev.Actor}
	var title string
	switch ev.Kind {
	case pgdb.FindingEventOwnerChanged, pgdb.FindingEventDueChanged:
		field := "owner"
		if ev.Kind == pgdb.FindingEventDueChanged {
			field = "due date"
		}
		typ, payload["field"], payload["from"], payload["to"] = events.TypeFindingAssigned, field, ev.FromValue, ev.ToValue
		title = fmt.Sprintf("Finding #%d %s set to %q by %s", ev.FindingID, field, ev.ToValue, ev.Actor)
		if ev.ToValue == "" {
			title = fmt.Sprintf("Finding #%d %s cleared by %s", ev.FindingID, field, ev.Actor)
		}
	default:
		payload["from"], payload["to"] = ev.FromStatus, ev.ToStatus
		title = fmt.Sprintf("Finding #%d moved from %s to %s by %s", ev.FindingID, ev.FromStatus, ev.ToStatus, ev.Actor)
	}
	if ev.SignoffID != nil {
		payload["signoff_id"] = *ev.SignoffID
	}
	a.publish(events.ActivityEvent{Type: typ, EngagementID: ev.EngagementID, Title: title, Payload: payload})
}

// vulnerabilityHistory returns a finding's history, oldest first.
func (a *API) vulnerabilityHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	if a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "findings need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if _, err := a.d.Engagements.GetFinding(ctx, id); err != nil {
		writeLookupErr(w, err, "finding not found")
		return
	}
	evs, err := a.d.Engagements.FindingEvents(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"finding_id": id, "events": evs})
}

type prepareTriageRequest struct {
	Operator    string `json:"operator"`
	KeyID       string `json:"key_id"`
	Attestation string `json:"attestation"`
	To          string `json:"to"`
	Note        string `json:"note"`
}

// vulnerabilityTriagePrepare returns the statement an operator signs to move
// a finding. It stores nothing.
func (a *API) vulnerabilityTriagePrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid finding id")
		return
	}
	var req prepareTriageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "findings need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.Engagements.PrepareTriage(ctx, pgdb.PrepareTriageInput{FindingID: id, Operator: req.Operator, KeyID: req.KeyID,
		Attestation: req.Attestation, To: strings.TrimSpace(req.To), Note: req.Note})
	if err != nil {
		writeTriageErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(p.Canonical),
		"statement_sha256": p.SHA256,
		"payload_type":     attest.PayloadType,
		"summary":          p.Summary,
	})
}

func writeTriageErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, pgdb.ErrTriageRefused):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeSignoffErr(w, err)
	}
}
