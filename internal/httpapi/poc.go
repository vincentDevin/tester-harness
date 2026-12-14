package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
)

// PoC review surface. An operator reviews a submitted PoC's body with its
// provenance, then approves it with a signed statement over the exact body
// hash (a poc_approval sign-off), or rejects it by name. There is deliberately
// no agent-facing approve path, and approval is always signed regardless of
// the operator-signature floor setting.

// pocsList is the operator's review queue: submitted PoCs across engagements,
// or one engagement's PoCs, newest first.
func (a *API) pocsList(w http.ResponseWriter, r *http.Request) {
	if a.d.PoCs == nil {
		writeErr(w, http.StatusServiceUnavailable, "PoCs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	var engagementID int64
	if s := r.URL.Query().Get("engagement_id"); s != "" {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "invalid engagement_id")
			return
		}
		engagementID = id
	}
	items, err := a.d.PoCs.List(ctx, engagementID, status, qInt(r, "limit", 200))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) pocGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid poc id")
		return
	}
	if a.d.PoCs == nil {
		writeErr(w, http.StatusServiceUnavailable, "PoCs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.PoCs.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "PoC not found")
		return
	}
	writeJSON(w, http.StatusOK, p)
}

type preparePoCApproveRequest struct {
	Operator    string `json:"operator"`
	KeyID       string `json:"key_id"`
	Attestation string `json:"attestation"`
}

// pocApprovePrepare returns the statement an operator signs, with their own
// key, to approve a submitted PoC: it commits to this exact body hash.
func (a *API) pocApprovePrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid poc id")
		return
	}
	var req preparePoCApproveRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.PoCs == nil {
		writeErr(w, http.StatusServiceUnavailable, "PoCs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.PoCs.PrepareApprove(ctx, pgdb.PrepareApproveInput{
		PoCID: id, Operator: req.Operator, KeyID: req.KeyID, Attestation: req.Attestation,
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

// pocApprove approves a submitted PoC with an operator's signed statement.
func (a *API) pocApprove(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid poc id")
		return
	}
	var req struct {
		Envelope *attest.Envelope `json:"envelope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Envelope == nil {
		writeErr(w, http.StatusBadRequest, "a signed envelope is required")
		return
	}
	if a.d.PoCs == nil {
		writeErr(w, http.StatusServiceUnavailable, "PoCs need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	// The approved body becomes evidence: stored in the evidence store and
	// cited from its row, so the engagement's audit bundle carries it. A
	// deployment without an evidence store approves without the blob.
	var evidenceBlob *pgdb.EvidenceBlob
	if a.d.Evidence != nil {
		poc, err := a.d.PoCs.Get(ctx, id)
		if err != nil {
			writeLookupErr(w, err, "PoC not found")
			return
		}
		ref, err := a.d.Evidence.PutBlob([]byte(poc.Body), evidence.MediaOctetStream)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		evidenceBlob = &pgdb.EvidenceBlob{
			SHA256: ref.SHA256, Bytes: ref.Bytes, MediaType: ref.MediaType,
			Truncated: ref.Truncated, Redacted: ref.Redacted,
		}
	}
	rec, err := a.d.PoCs.ApproveSigned(ctx, pgdb.ApproveSignedInput{
		PoCID: id, Envelope: *req.Envelope, At: time.Now(), Evidence: evidenceBlob,
	})
	if err != nil {
		writeDecisionErr(w, err)
		return
	}
	a.publishPoCReviewed(rec)
	writeJSON(w, http.StatusOK, rec)
}

// pocReject rejects a submitted PoC by the reviewer's name, under the admin
// token. It needs no signature: a rejected PoC runs in no state.
func (a *API) pocReject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid poc id")
		return
	}
	var req struct {
		ReviewedBy string `json:"reviewed_by"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.PoCs == nil {
		writeErr(w, http.StatusServiceUnavailable, "PoCs need Postgres")
		return
	}
	if strings.TrimSpace(req.ReviewedBy) == "" {
		writeErr(w, http.StatusBadRequest, "reviewed_by is required")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rec, err := a.d.PoCs.Reject(ctx, pgdb.RejectPoCInput{PoCID: id, ReviewedBy: req.ReviewedBy})
	if err != nil {
		writeDecisionErr(w, err)
		return
	}
	a.publishPoCReviewed(rec)
	writeJSON(w, http.StatusOK, rec)
}

func (a *API) publishPoCReviewed(rec pgdb.PoCArtifact) {
	if a.d.Bus == nil {
		return
	}
	a.d.Bus.Publish(events.ActivityEvent{
		Type: events.TypePoCReviewed, Source: events.SourceOperator, Status: events.StatusCompleted,
		EngagementID: rec.EngagementID, Title: "PoC #" + strconv.FormatInt(rec.ID, 10) + " " + rec.Status,
		Payload: map[string]any{
			"poc_id": rec.ID, "status": rec.Status, "body_sha256": rec.BodySHA256,
			"reviewed_by": rec.ReviewedBy,
		},
	})
}
