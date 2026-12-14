package httpapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	"tester-harness/internal/bounty"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// --- signed client authorizations (operator-only: /api/ takes the admin token) ---

// authorizationView adds whether the authorization is in force right now.
type authorizationView struct {
	pgdb.Authorization
	InForce          bool   `json:"in_force"`
	NotInForceReason string `json:"not_in_force_reason,omitempty"`
	MachineChecked   bool   `json:"machine_checked"`
}

func viewAuthorization(a pgdb.Authorization, now time.Time) authorizationView {
	ok, why := a.CoversAt(now)
	return authorizationView{Authorization: a, InForce: ok, NotInForceReason: why, MachineChecked: a.MachineChecked()}
}

func (a *API) authorizationsList(w http.ResponseWriter, r *http.Request) {
	if a.d.Authorizations == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []any{}})
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rows, err := a.d.Authorizations.List(ctx, qInt(r, "limit", 200))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	now := time.Now()
	items := make([]authorizationView, 0, len(rows))
	for _, row := range rows {
		items = append(items, viewAuthorization(row, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (a *API) authorizationGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid authorization id")
		return
	}
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rec, err := a.d.Authorizations.Get(ctx, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, viewAuthorization(rec, time.Now()))
}

// authorizationsCreate records a signed authorization from a multipart upload.
// The uploading operator attests it in the same request.
func (a *API) authorizationsCreate(w http.ResponseWriter, r *http.Request) {
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pgdb.MaxAuthorizationBytes+1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil { //nolint:gosec // G120: the body is capped by http.MaxBytesReader just above
		writeErr(w, http.StatusBadRequest, "expected a multipart form under the size limit: "+err.Error())
		return
	}
	file, header, err := r.FormFile("document")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "document file is required")
		return
	}
	defer func() { _ = file.Close() }()
	doc, err := io.ReadAll(io.LimitReader(file, pgdb.MaxAuthorizationBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "read document: "+err.Error())
		return
	}

	in := pgdb.CreateAuthorizationInput{
		Title:        r.FormValue("title"),
		ClientName:   r.FormValue("client_name"),
		Document:     doc,
		ContentType:  header.Header.Get("Content-Type"),
		Filename:     filepath.Base(header.Filename),
		ScopeSummary: r.FormValue("scope_summary"),
		AttestedBy:   r.FormValue("attested_by"),
		Attestation:  r.FormValue("attestation"),

		ProgramFormat: strings.TrimSpace(r.FormValue("program_format")),

		RequireSignature: a.d.RequireOperatorSignature,
		Audit:            authorizationRecorded,
	}
	if in.Scope, err = parseScopeField([]byte(r.FormValue("scope"))); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if raw := strings.TrimSpace(r.FormValue("envelope")); raw != "" {
		if in.AttestedBy != "" || in.Attestation != "" {
			writeErr(w, http.StatusBadRequest, "send either a signed envelope or attested_by and attestation, not both")
			return
		}
		in.Envelope = new(attest.Envelope)
		if err := json.Unmarshal([]byte(raw), in.Envelope); err != nil {
			writeErr(w, http.StatusBadRequest, "envelope is not a DSSE envelope: "+err.Error())
			return
		}
	}
	if in.ValidFrom, err = parseWhen(r.FormValue("valid_from"), a.d.Loc, false); err != nil {
		writeErr(w, http.StatusBadRequest, "valid_from: "+err.Error())
		return
	}
	if in.ValidUntil, err = parseWhen(r.FormValue("valid_until"), a.d.Loc, true); err != nil {
		writeErr(w, http.StatusBadRequest, "valid_until: "+err.Error())
		return
	}

	ctx, cancel := reqCtx(r)
	defer cancel()
	rec, created, err := a.d.Authorizations.Create(ctx, in)
	if err != nil {
		writeSignoffErr(w, err)
		return
	}
	if !created {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error": fmt.Sprintf("this document is already recorded as authorization %d; "+
				"its recorded details were kept", rec.ID),
			"authorization": viewAuthorization(rec, time.Now()),
		})
		return
	}
	for _, ev := range rec.Audited {
		a.publish(ev)
	}
	writeJSON(w, http.StatusCreated, viewAuthorization(rec, time.Now()))
}

// authorizationRecorded is the record of a new authorization, written with
// it.
func authorizationRecorded(rec pgdb.Authorization) []events.ActivityEvent {
	payload := map[string]any{
		"authorization_id": rec.ID,
		"client_name":      rec.ClientName,
		"document_sha256":  rec.DocumentSHA256,
		"attested_by":      rec.AttestedBy,
		"assurance":        rec.Assurance,
		"signoff_id":       rec.SignoffID,
		"key_id":           rec.KeyID,
		"valid_from":       rec.ValidFrom,
		"valid_until":      rec.ValidUntil,
		"scope_sha256":     rec.ScopeSHA256,
	}
	if rec.Program != nil {
		payload["program_format"] = rec.Program.Format
		payload["program_parser_version"] = rec.Program.ParserVersion
	}
	return []events.ActivityEvent{{
		Type: events.TypeAuthorizationRecorded, Source: events.SourceOperator, Status: events.StatusCompleted,
		Title:   fmt.Sprintf("Authorization %d recorded: %s", rec.ID, rec.Title),
		Payload: payload,
	}}
}

// authorizationProgramParse reads a bug-bounty program file and returns what
// importing it records: the program, the scope it maps to with that scope's
// digest, and the assets the gate cannot enforce. It stores nothing: saving
// is POST /api/authorizations with program_format and this scope, attested
// like any upload.
func (a *API) authorizationProgramParse(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, pgdb.MaxAuthorizationBytes+1<<20)
	if err := r.ParseMultipartForm(1 << 20); err != nil { //nolint:gosec // G120: the body is capped by http.MaxBytesReader just above
		writeErr(w, http.StatusBadRequest, "expected a multipart form under the size limit: "+err.Error())
		return
	}
	file, _, err := r.FormFile("document")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "document file is required")
		return
	}
	defer func() { _ = file.Close() }()
	doc, err := io.ReadAll(io.LimitReader(file, pgdb.MaxAuthorizationBytes+1))
	if err != nil || int64(len(doc)) > pgdb.MaxAuthorizationBytes {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("the document must be readable and at most %d bytes", pgdb.MaxAuthorizationBytes))
		return
	}
	imp, scope, err := bounty.Import(strings.TrimSpace(r.FormValue("format")), bytes.NewReader(doc))
	switch {
	case errors.Is(err, bounty.ErrAllowsNothing):
		writeJSON(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "program": imp})
		return
	case err != nil:
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	digest, _, err := pgdb.ScopeDigest(scope)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	sum := sha256.Sum256(doc)
	writeJSON(w, http.StatusOK, map[string]any{
		"program":         imp,
		"scope":           scope,
		"scope_sha256":    digest,
		"document_sha256": hex.EncodeToString(sum[:]),
	})
}

type prepareAuthorizationRequest struct {
	Operator       string          `json:"operator"`
	KeyID          string          `json:"key_id"`
	Attestation    string          `json:"attestation"`
	DocumentSHA256 string          `json:"document_sha256"`
	ClientName     string          `json:"client_name"`
	ValidFrom      string          `json:"valid_from"`
	ValidUntil     string          `json:"valid_until"`
	Scope          json.RawMessage `json:"scope"`
}

// authorizationsPrepare returns the statement an operator signs to attest a
// client authorization. The dates are read as the upload reads them, so the
// signed window is the one that will be recorded.
func (a *API) authorizationsPrepare(w http.ResponseWriter, r *http.Request) {
	var req prepareAuthorizationRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	in := pgdb.PrepareAuthorizationSignoffInput{
		Operator: req.Operator, KeyID: req.KeyID, Attestation: req.Attestation,
		DocumentSHA256: req.DocumentSHA256, ClientName: req.ClientName,
	}
	var err error
	if in.Scope, err = parseScopeField(req.Scope); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.ValidFrom, err = parseWhen(req.ValidFrom, a.d.Loc, false); err != nil {
		writeErr(w, http.StatusBadRequest, "valid_from: "+err.Error())
		return
	}
	if in.ValidUntil, err = parseWhen(req.ValidUntil, a.d.Loc, true); err != nil {
		writeErr(w, http.StatusBadRequest, "valid_until: "+err.Error())
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.Authorizations.PrepareSignoff(ctx, in)
	if err != nil {
		writeSignoffErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":        base64.StdEncoding.EncodeToString(p.Canonical),
		"statement_sha256": p.SHA256,
		"payload_type":     attest.PayloadType,
		"summary":          p.Summary,
	})
}

// authorizationProgramRoE suggests Rules of Engagement for testing under the
// bug-bounty program an authorization was imported from: its scope, the tool
// rules its prohibitions suggest and a narrative of its terms. It stores
// nothing; the operator edits the suggestion, saves it as an engagement's
// draft and signs it.
func (a *API) authorizationProgramRoE(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid authorization id")
		return
	}
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rec, err := a.d.Authorizations.Get(ctx, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if rec.Program == nil || rec.Scope == nil {
		writeErr(w, http.StatusUnprocessableEntity, fmt.Sprintf("authorization %d was not imported from a bug-bounty program", id))
		return
	}
	doc, narrative, err := bounty.DraftRoE(*rec.Program, *rec.Scope)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"document": doc, "narrative": narrative})
}

// writeSignoffErr maps a refused sign-off to 403, a stale one to 409, and any
// other failure to a 400.
func writeSignoffErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrSignoffRefused):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, pgdb.ErrSignoffStale):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}

// authorizationDocument returns the signed document after re-checking its digest.
func (a *API) authorizationDocument(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid authorization id")
		return
	}
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	doc, contentType, filename, err := a.d.Authorizations.Document(ctx, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if filename == "" || filename == "." {
		filename = fmt.Sprintf("authorization-%d", id)
	}
	// Never render an uploaded document on the dashboard origin.
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": filename}))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(doc) //nolint:gosec // G705: served as an attachment with nosniff and a sandboxing CSP
}

func (a *API) engagementAuthorizationGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Authorizations == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rec, err := a.d.Authorizations.ForEngagement(ctx, id)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, viewAuthorization(rec, time.Now()))
}

type engagementAuthorizationReq struct {
	AuthorizationID int64 `json:"authorization_id"`
}

// engagementAuthorizationPut attaches (or replaces) the authorization covering
// an in-progress engagement. The authorization must be in force now.
func (a *API) engagementAuthorizationPut(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	var req engagementAuthorizationReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.AuthorizationID <= 0 {
		writeErr(w, http.StatusBadRequest, "body must be {\"authorization_id\": <positive integer>}")
		return
	}
	if a.d.Authorizations == nil || a.d.Engagements == nil {
		writeErr(w, http.StatusServiceUnavailable, "authorizations store unavailable")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	auth, err := a.d.Authorizations.Get(ctx, req.AuthorizationID)
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	if ok, why := auth.CoversAt(time.Now()); !ok {
		writeErr(w, http.StatusUnprocessableEntity, why)
		return
	}
	eng, _, err := a.d.Engagements.SetAuthorization(ctx, id, auth.ID, func(previous *int64) []events.ActivityEvent {
		return []events.ActivityEvent{{
			Type: events.TypeAuthorizationAttached, Source: events.SourceOperator, Status: events.StatusCompleted, EngagementID: id,
			Title: fmt.Sprintf("Authorization %d attached to engagement %d", auth.ID, id),
			Payload: map[string]any{
				"authorization_id":          auth.ID,
				"previous_authorization_id": previous,
				"client_name":               auth.ClientName,
			},
		}}
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	for _, ev := range eng.Audited {
		a.publish(ev)
	}
	if _, err := a.d.Control.Refresh(ctx, eng.ID); err != nil {
		a.d.Logger.Warn("Rebinding the engagement's sessions under its new authorization failed",
			zap.Int64("engagement_id", eng.ID), zap.Error(err))
	}
	writeJSON(w, http.StatusOK, eng)
}

// publish records an operator action on the activity bus (and so the audit log).
func (a *API) publish(ev events.ActivityEvent) {
	if a.d.Bus == nil {
		return
	}
	ev.Source = events.SourceOperator
	ev.Status = events.StatusCompleted
	a.d.Bus.Publish(ev)
}

func writeStoreErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, pgdb.ErrNotInProgress):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrOutsideAuthorization):
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

// parseWhen accepts RFC 3339, a datetime-local value or a bare date (in loc).
// A bare end date covers that whole day.
func parseWhen(s string, loc *time.Location, endOfDay bool) (*time.Time, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t, nil
	}
	if t, err := time.ParseInLocation("2006-01-02T15:04", s, loc); err == nil {
		return &t, nil
	}
	t, err := time.ParseInLocation(time.DateOnly, s, loc)
	if err != nil {
		return nil, fmt.Errorf("%q is not RFC 3339, YYYY-MM-DDTHH:MM or YYYY-MM-DD", s)
	}
	if endOfDay {
		t = t.AddDate(0, 0, 1)
	}
	return &t, nil
}
