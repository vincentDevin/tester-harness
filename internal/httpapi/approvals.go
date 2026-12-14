package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

var approvalStatuses = map[string]bool{
	"": true, pgdb.ApprovalPending: true, pgdb.ApprovalApproved: true, pgdb.ApprovalDenied: true, pgdb.ApprovalExpired: true,
}

// approvalsList lists approval requests, newest first, optionally by status
// and engagement.
func (a *API) approvalsList(w http.ResponseWriter, r *http.Request) {
	if a.d.Approvals == nil {
		writeErr(w, http.StatusServiceUnavailable, "approvals need Postgres")
		return
	}
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	if !approvalStatuses[status] {
		writeErr(w, http.StatusBadRequest, "status must be pending, approved, denied or expired")
		return
	}
	var engagementID int64
	if s := r.URL.Query().Get("engagement_id"); s != "" {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid engagement_id")
			return
		}
		engagementID = id
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	list, err := a.d.Approvals.List(ctx, status, engagementID, min(max(qInt(r, "limit", 100), 1), 500))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) approvalGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid approval id")
		return
	}
	if a.d.Approvals == nil {
		writeErr(w, http.StatusServiceUnavailable, "approvals need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	req, err := a.d.Approvals.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "approval request not found")
		return
	}
	writeJSON(w, http.StatusOK, req)
}

// approvalDecision is a signed statement envelope, or the typed decision.
type approvalDecision struct {
	Envelope  *attest.Envelope `json:"envelope"`
	Approved  *bool            `json:"approved"`
	Note      string           `json:"note"`
	DecidedBy string           `json:"decided_by"`
}

// approvalDecide answers a held action. The agent waiting on it runs or is
// refused at once; a request already decided or past its deadline is 409.
func (a *API) approvalDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid approval id")
		return
	}
	var req approvalDecision
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Envelope != nil {
		a.approvalDecideSigned(w, r, id, req)
		return
	}
	if a.d.RequireOperatorSignature {
		writeErr(w, http.StatusForbidden, "The accountability floor requires an operator signature: sign the decision prepared at /decision/prepare with an enrolled operator key")
		return
	}
	req.DecidedBy = strings.TrimSpace(req.DecidedBy)
	switch {
	case req.Approved == nil:
		writeErr(w, http.StatusBadRequest, "approved (true or false) is required")
		return
	case req.DecidedBy == "":
		writeErr(w, http.StatusBadRequest, "decided_by is required")
		return
	case a.d.Approvals == nil:
		writeErr(w, http.StatusServiceUnavailable, "approvals need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	decided, err := a.d.Approvals.Decide(ctx, id, *req.Approved, req.DecidedBy, strings.TrimSpace(req.Note))
	if err != nil {
		writeDecisionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, decided)
}

func (a *API) approvalDecideSigned(w http.ResponseWriter, r *http.Request, id int64, req approvalDecision) {
	if req.Approved != nil || req.DecidedBy != "" || req.Note != "" {
		writeErr(w, http.StatusBadRequest, "send either a signed envelope or approved, decided_by and note, not both")
		return
	}
	if a.d.Approvals == nil {
		writeErr(w, http.StatusServiceUnavailable, "approvals need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	decided, err := a.d.Approvals.DecideSigned(ctx, id, *req.Envelope, time.Now())
	if err != nil {
		if errors.Is(err, pgdb.ErrSignoffRefused) {
			// A refused decision is audited: who tried to decide what, and why not.
			a.publish(events.ActivityEvent{
				Type: events.TypeApprovalDecisionRefused, Title: fmt.Sprintf("A decision on approval request #%d was refused", id),
				Payload: map[string]any{events.PayloadApprovalID: id, events.PayloadReason: err.Error()},
			})
		}
		writeDecisionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, decided)
}

type prepareDecisionRequest struct {
	Operator string `json:"operator"`
	KeyID    string `json:"key_id"`
	Approved *bool  `json:"approved"`
	Note     string `json:"note"`
}

// approvalDecisionPrepare returns the statement an operator signs, with their
// own key, to decide a held action.
func (a *API) approvalDecisionPrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid approval id")
		return
	}
	var req prepareDecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Approved == nil {
		writeErr(w, http.StatusBadRequest, "a body with approved (true or false) is required")
		return
	}
	if a.d.Approvals == nil {
		writeErr(w, http.StatusServiceUnavailable, "approvals need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.Approvals.PrepareDecision(ctx, pgdb.PrepareDecisionInput{
		ApprovalID: id, Operator: req.Operator, KeyID: req.KeyID, Approved: *req.Approved, Note: req.Note,
	})
	if err != nil {
		writeDecisionErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(p.Canonical),
		"statement_sha256": p.SHA256,
		"payload_type":     attest.PayloadType,
		"summary":          p.Summary,
	})
}

func writeDecisionErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrSignoffRefused):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, pgdb.ErrSignoffStale):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrApprovalClosed):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrPoCNotSubmitted):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}
