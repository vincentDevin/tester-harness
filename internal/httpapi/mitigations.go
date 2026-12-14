package httpapi

import (
	"context"
	"fmt"
	"net/http"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mitigation"
)

// Mitigations reads and re-evaluates candidate mitigations. Evaluate is the
// only write: it re-derives the gates from recorded facts. There is no endpoint
// that sets a gate or a status by hand.
type Mitigations interface {
	Get(ctx context.Context, id int64) (mitigation.Mitigation, error)
	List(ctx context.Context, filter pgdb.MitigationFilter) ([]mitigation.Mitigation, error)
	Evaluate(ctx context.Context, id int64) (mitigation.Mitigation, error)
}

// engagementMitigations lists an engagement's mitigations. A candidate is
// re-evaluated against the current facts, so the console never shows a stale
// gate; a status change is recorded as an event.
func (a *API) engagementMitigations(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.Mitigations == nil {
		writeErr(w, http.StatusServiceUnavailable, "mitigations need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.Mitigations.List(ctx, pgdb.MitigationFilter{EngagementID: id})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	for i := range items {
		items[i] = a.refreshMitigation(ctx, items[i])
	}
	writeJSON(w, http.StatusOK, map[string]any{"mitigations": items})
}

// mitigationGet returns one mitigation, re-evaluated from the current facts.
func (a *API) mitigationGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid mitigation id")
		return
	}
	if a.d.Mitigations == nil {
		writeErr(w, http.StatusServiceUnavailable, "mitigations need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	m, err := a.d.Mitigations.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "no such mitigation")
		return
	}
	writeJSON(w, http.StatusOK, a.refreshMitigation(ctx, m))
}

// mitigationEvaluate makes the gates transition now and returns the result.
// It is the operator's "re-read the gates" action; it never sets a status.
func (a *API) mitigationEvaluate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid mitigation id")
		return
	}
	if a.d.Mitigations == nil {
		writeErr(w, http.StatusServiceUnavailable, "mitigations need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	evaluated, err := a.d.Mitigations.Evaluate(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "no such mitigation")
		return
	}
	writeJSON(w, http.StatusOK, evaluated)
}

// refreshMitigation re-evaluates a candidate and records a status change as an
// accountability event, so a gate that flips is never silent.
func (a *API) refreshMitigation(ctx context.Context, m mitigation.Mitigation) mitigation.Mitigation {
	if m.Status != mitigation.StatusCandidate {
		return m
	}
	before := m.Status
	evaluated, err := a.d.Mitigations.Evaluate(ctx, m.ID)
	if err != nil {
		return m
	}
	if evaluated.Status == before {
		return evaluated
	}
	typ := events.TypeMitigationValidated
	title := fmt.Sprintf("Mitigation #%d for finding #%d validated by its gates", evaluated.ID, evaluated.FindingID)
	if evaluated.Status == mitigation.StatusRejected {
		typ = events.TypeMitigationRejected
		title = fmt.Sprintf("Mitigation #%d for finding #%d rejected by a gate", evaluated.ID, evaluated.FindingID)
	}
	a.publish(events.ActivityEvent{
		Type: typ, EngagementID: evaluated.EngagementID, Title: title,
		Payload: map[string]any{
			events.PayloadMitigationID: evaluated.ID, events.PayloadFindingID: evaluated.FindingID,
			events.PayloadKind: evaluated.Kind, events.PayloadStatus: evaluated.Status,
			events.PayloadGate1: evaluated.Gate1, events.PayloadGate2: evaluated.Gate2,
		},
	})
	return evaluated
}
