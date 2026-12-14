package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/attest"
	"tester-harness/internal/capability"
	pgdb "tester-harness/internal/database/postgres"
)

// capabilityStageRequest is an operator staging a capability revision.
type capabilityStageRequest struct {
	Kind         string          `json:"kind"`
	Name         string          `json:"name"`
	Content      json.RawMessage `json:"content"`
	LessonID     int64           `json:"lesson_id,omitempty"`
	EngagementID int64           `json:"engagement_id,omitempty"`
	Rationale    string          `json:"rationale,omitempty"`
	By           string          `json:"by,omitempty"`
}

// capabilityAdoptRequest is the prepare and adopt payload.
type capabilityAdoptRequest struct {
	Operator    string           `json:"operator"`
	KeyID       string           `json:"key_id"`
	Attestation string           `json:"attestation"`
	Envelope    *attest.Envelope `json:"envelope"`
}

// capabilityDecisionRequest is reject/rollback.
type capabilityDecisionRequest struct {
	By   string `json:"by"`
	Note string `json:"note"`
}

// capabilitiesList returns capability revisions (filterable) and the active
// layer currently swapped into the running process.
func (a *API) capabilitiesList(w http.ResponseWriter, r *http.Request) {
	if a.d.Capabilities == nil {
		writeErr(w, http.StatusServiceUnavailable, "the capability layer needs Postgres")
		return
	}
	q := r.URL.Query()
	f := capability.ListFilter{Status: q.Get("status"), Kind: q.Get("kind"), Name: q.Get("name")}
	if raw := q.Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeErr(w, http.StatusBadRequest, "limit must be a positive integer")
			return
		}
		f.Limit = n
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.Capabilities.List(ctx, f)
	if err != nil {
		writeCapabilityErr(w, err)
		return
	}
	if items == nil {
		items = []capability.Revision{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"revisions": items, "count": len(items),
		"active":     a.d.Capabilities.Registry().Snapshot(),
		"reloadable": capability.Kinds, "immutable": capability.Immutable(),
	})
}

// capabilityGet returns one revision with its diff, provenance and gates.
func (a *API) capabilityGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	if a.d.Capabilities == nil {
		writeErr(w, http.StatusServiceUnavailable, "the capability layer needs Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rev, err := a.d.Capabilities.Get(ctx, id)
	if err != nil {
		writeCapabilityErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

// capabilityStage stores a staged revision; nothing is applied until signed.
func (a *API) capabilityStage(w http.ResponseWriter, r *http.Request) {
	if a.d.Capabilities == nil {
		writeErr(w, http.StatusServiceUnavailable, "the capability layer needs Postgres")
		return
	}
	var req capabilityStageRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	raw, err := json.Marshal(map[string]any{
		"schema_version": capability.SchemaVersion,
		"kind":           req.Kind,
		"name":           req.Name,
		"content":        req.Content,
		"provenance": capability.Provenance{
			LessonID: req.LessonID, EngagementID: req.EngagementID, Rationale: req.Rationale,
		},
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rev, err := a.d.Capabilities.StageRaw(ctx, raw, actorOr(req.By))
	if err != nil {
		writeCapabilityErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

// capabilityAdoptPrepare builds the statement the operator signs to reload.
func (a *API) capabilityAdoptPrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	if a.d.Capabilities == nil {
		writeErr(w, http.StatusServiceUnavailable, "the capability layer needs Postgres")
		return
	}
	var req capabilityAdoptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.Capabilities.PrepareAdoption(ctx, id, req.Operator, req.KeyID, req.Attestation, time.Time{})
	if err != nil {
		writeCapabilityErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement":    base64.StdEncoding.EncodeToString(p.Canonical),
		"payload_type": attest.PayloadType,
		"canonical":    string(p.Canonical), "sha256": p.SHA256, "summary": p.Summary,
	})
}

// capabilityAdopt applies a signed reload of a staged revision.
func (a *API) capabilityAdopt(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	if a.d.Capabilities == nil {
		writeErr(w, http.StatusServiceUnavailable, "the capability layer needs Postgres")
		return
	}
	var req capabilityAdoptRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Envelope == nil {
		writeErr(w, http.StatusBadRequest, "a signed envelope is required")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rev, err := a.d.Capabilities.Adopt(ctx, id, *req.Envelope)
	if err != nil {
		writeCapabilityErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

// capabilityReject refuses a staged revision.
func (a *API) capabilityReject(w http.ResponseWriter, r *http.Request) {
	a.decideCapability(w, r, func(ctx context.Context, id int64, by, note string) (capability.Revision, error) {
		return a.d.Capabilities.Reject(ctx, id, by, note)
	})
}

// capabilityRollback undoes an active revision and restores the previous one.
func (a *API) capabilityRollback(w http.ResponseWriter, r *http.Request) {
	a.decideCapability(w, r, func(ctx context.Context, id int64, by, note string) (capability.Revision, error) {
		return a.d.Capabilities.Rollback(ctx, id, by, note)
	})
}

func (a *API) decideCapability(w http.ResponseWriter, r *http.Request, fn func(context.Context, int64, string, string) (capability.Revision, error)) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid revision id")
		return
	}
	if a.d.Capabilities == nil {
		writeErr(w, http.StatusServiceUnavailable, "the capability layer needs Postgres")
		return
	}
	var req capabilityDecisionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	rev, err := fn(ctx, id, strings.TrimSpace(req.By), strings.TrimSpace(req.Note))
	if err != nil {
		writeCapabilityErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rev)
}

func writeCapabilityErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, capability.ErrUnavailable):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, pgdb.ErrSignoffRefused):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, pgdb.ErrSignoffStale):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}
