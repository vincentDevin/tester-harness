package httpapi

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// --- agent checkpoints: the operator reads and answers them ---

func (a *API) checkpointsList(w http.ResponseWriter, r *http.Request) {
	if a.d.Checkpoints == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	list, err := a.d.Checkpoints.List(ctx, int64(qInt(r, "engagement_id", 0)), r.URL.Query().Get("status"), qInt(r, "limit", 100))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if list == nil {
		list = []pgdb.Checkpoint{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": list})
}

func (a *API) checkpointGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid checkpoint id")
		return
	}
	if a.d.Checkpoints == nil {
		writeErr(w, http.StatusServiceUnavailable, "checkpoints need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	c, err := a.d.Checkpoints.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "checkpoint not found")
		return
	}
	writeJSON(w, http.StatusOK, c)
}

// checkpointAnswer is a typed answer, or a signed one with its envelope.
type checkpointAnswer struct {
	Answer     string           `json:"answer"`
	Choice     string           `json:"choice"`
	AnsweredBy string           `json:"answered_by"`
	Envelope   *attest.Envelope `json:"envelope"`
}

// checkpointAnswer answers an open checkpoint once. A blocking one stops
// holding the engagement.
func (a *API) checkpointAnswerPost(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid checkpoint id")
		return
	}
	var req checkpointAnswer
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Checkpoints == nil {
		writeErr(w, http.StatusServiceUnavailable, "checkpoints need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	var (
		c   pgdb.Checkpoint
		err error
	)
	switch {
	case req.Envelope != nil && req.AnsweredBy != "":
		writeErr(w, http.StatusBadRequest, "send either a signed envelope or answered_by, not both")
		return
	case req.Envelope != nil:
		c, err = a.d.Checkpoints.AnswerSigned(ctx, id, req.Answer, req.Choice, *req.Envelope, time.Time{}, checkpointAudit)
	default:
		if a.d.RequireOperatorSignature {
			if cur, gerr := a.d.Checkpoints.Get(ctx, id); gerr == nil && cur.Blocking {
				writeErr(w, http.StatusForbidden, "The accountability floor requires an operator signature and this checkpoint holds the engagement: "+
					"sign the answer prepared at /answer/prepare with an enrolled operator key")
				return
			}
		}
		c, err = a.d.Checkpoints.Answer(ctx, pgdb.AnswerCheckpointInput{
			ID: id, Answer: req.Answer, Choice: req.Choice, AnsweredBy: req.AnsweredBy, Audit: checkpointAudit,
		})
	}
	if err != nil {
		writeCheckpointErr(w, err)
		return
	}
	a.answered(r, c)
	writeJSON(w, http.StatusOK, c)
}

type prepareAnswerRequest struct {
	Operator    string `json:"operator"`
	KeyID       string `json:"key_id"`
	Attestation string `json:"attestation"`
	Answer      string `json:"answer"`
	Choice      string `json:"choice"`
}

// checkpointAnswerPrepare returns the statement an operator signs to answer
// a checkpoint. It stores nothing.
func (a *API) checkpointAnswerPrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid checkpoint id")
		return
	}
	var req prepareAnswerRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Checkpoints == nil {
		writeErr(w, http.StatusServiceUnavailable, "checkpoints need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.Checkpoints.PrepareAnswer(ctx, pgdb.PrepareAnswerInput{ID: id, Operator: req.Operator, KeyID: req.KeyID,
		Attestation: req.Attestation, Answer: req.Answer, Choice: req.Choice})
	if err != nil {
		writeCheckpointErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(p.Canonical),
		"statement_sha256": p.SHA256,
		"payload_type":     attest.PayloadType,
		"summary":          p.Summary,
	})
}

// checkpointAudit is the record of an answer, written in its transaction:
// the answer's digest, not its text.
func checkpointAudit(c pgdb.Checkpoint) []events.ActivityEvent {
	sum := sha256.Sum256([]byte(c.Answer))
	payload := map[string]any{"checkpoint_id": c.ID, "answered_by": c.AnsweredBy, "answer_sha256": hex.EncodeToString(sum[:]),
		"blocking": c.Blocking}
	if c.AnswerChoice != "" {
		payload["choice"] = c.AnswerChoice
	}
	if c.SignoffID != nil {
		payload["signoff_id"] = *c.SignoffID
	}
	return []events.ActivityEvent{{
		Type: events.TypeCheckpointAnswered, Source: events.SourceOperator, Status: events.StatusCompleted,
		EngagementID: c.EngagementID, Payload: payload,
		Title: fmt.Sprintf("Checkpoint #%d answered by %s: %s", c.ID, c.AnsweredBy, c.Title),
	}}
}

// answered fans the answer's record out and lifts a blocking checkpoint's
// hold.
func (a *API) answered(r *http.Request, c pgdb.Checkpoint) {
	for _, ev := range c.Audited {
		a.publish(ev)
	}
	if c.Blocking {
		if _, err := a.d.Control.Refresh(r.Context(), c.EngagementID); err != nil {
			a.d.Logger.Warn("Lifting a checkpoint's hold failed", zap.Int64("checkpoint_id", c.ID), zap.Error(err))
		}
	}
}

func writeCheckpointErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrCheckpointClosed):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrNotFound) && !errors.Is(err, pgdb.ErrSignoffRefused):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, pgdb.ErrInvalidAnswer):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		writeSignoffErr(w, err)
	}
}
