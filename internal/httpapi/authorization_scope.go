package httpapi

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/sandbox"
)

// parseScopeField reads an optional machine-checked scope; empty is none.
func parseScopeField(raw []byte) (*sandbox.TargetScope, error) {
	if s := strings.TrimSpace(string(raw)); s == "" || s == "null" {
		return nil, nil
	}
	t, err := sandbox.ParseTargetScope(raw)
	if err != nil {
		return nil, err
	}
	return &t, nil
}

type prepareScopeRequest struct {
	Operator    string          `json:"operator"`
	KeyID       string          `json:"key_id"`
	Attestation string          `json:"attestation"`
	Scope       json.RawMessage `json:"scope"`
}

// authorizationScopePrepare returns the statement an operator signs to record
// a scope on an authorization that has none. It stores nothing.
func (a *API) authorizationScopePrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid authorization id")
		return
	}
	var req prepareScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	scope, err := parseScopeField(req.Scope)
	if err != nil || scope == nil {
		writeErr(w, http.StatusBadRequest, scopeRequired(err))
		return
	}
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.Authorizations.PrepareScope(ctx, pgdb.PrepareScopeInput{
		AuthorizationID: id, Operator: req.Operator, KeyID: req.KeyID, Attestation: req.Attestation, Scope: *scope,
	})
	if err != nil {
		writeScopeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(p.Canonical),
		"statement_sha256": p.SHA256,
		"payload_type":     attest.PayloadType,
		"summary":          p.Summary,
	})
}

type recordScopeRequest struct {
	Scope      json.RawMessage  `json:"scope"`
	Envelope   *attest.Envelope `json:"envelope"`
	AttestedBy string           `json:"attested_by"`
}

// authorizationScopePut records the scope of an authorization recorded
// without one, attested by an operator signature or a typed name. Once.
func (a *API) authorizationScopePut(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid authorization id")
		return
	}
	var req recordScopeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Envelope != nil && req.AttestedBy != "" {
		writeErr(w, http.StatusBadRequest, "send either a signed envelope or attested_by, not both")
		return
	}
	scope, err := parseScopeField(req.Scope)
	if err != nil || scope == nil {
		writeErr(w, http.StatusBadRequest, scopeRequired(err))
		return
	}
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rec, err := a.d.Authorizations.RecordScope(ctx, pgdb.RecordScopeInput{
		AuthorizationID: id, Scope: *scope, Envelope: req.Envelope, AttestedBy: req.AttestedBy,
		RequireSignature: a.d.RequireOperatorSignature, Audit: scopeRecorded,
	})
	if err != nil {
		writeScopeErr(w, err)
		return
	}
	for _, ev := range rec.Audited {
		a.publish(ev)
	}
	if _, err := a.d.Control.RefreshAuthorization(ctx, rec.ID); err != nil {
		a.d.Logger.Warn("Rebinding sessions under the authorization's new scope failed",
			zap.Int64("authorization_id", rec.ID), zap.Error(err))
	}
	writeJSON(w, http.StatusOK, viewAuthorization(rec, time.Now()))
}

func scopeRequired(err error) string {
	if err != nil {
		return err.Error()
	}
	return "scope is required: the cidrs, hostnames or url_globs the authorization covers"
}

// writeScopeErr maps a second scope to 409, an unknown authorization to 404
// and the rest as a sign-off. A refusal can wrap a missing key, so it wins.
func writeScopeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrScopeRecorded):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrNotFound) && !errors.Is(err, pgdb.ErrSignoffRefused):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeSignoffErr(w, err)
	}
}

// scopeRecorded is the record of a scope set on an authorization, written
// with it.
func scopeRecorded(rec pgdb.Authorization) []events.ActivityEvent {
	return []events.ActivityEvent{{
		Type: events.TypeAuthorizationScope, Source: events.SourceOperator, Status: events.StatusCompleted,
		Title: fmt.Sprintf("Scope recorded on authorization %d", rec.ID),
		Payload: map[string]any{
			"authorization_id":  rec.ID,
			"scope_sha256":      rec.ScopeSHA256,
			"scope_attested_by": rec.ScopeAttestedBy,
			"scope_signoff_id":  rec.ScopeSignoffID,
		},
	}}
}
