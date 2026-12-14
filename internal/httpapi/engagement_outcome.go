package httpapi

import (
	"errors"
	"net/http"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// engagementOutcome returns the engagement's stored outcome ledger, or 404
// when it has none: the engagement is still open, or was closed before the
// ledger landed.
func (a *API) engagementOutcome(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.EngagementOutcomes == nil {
		writeErr(w, http.StatusServiceUnavailable, "the outcome ledger requires Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	o, err := a.d.EngagementOutcomes.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "engagement outcome not found")
		return
	}
	writeJSON(w, http.StatusOK, o)
}

// engagementOutcomeRecompute recomputes the ledger from the engagement's
// current facts and records that it was recomputed: the row's counter advances
// and its recomputed_at is set, and an accountability event announces it. A
// late change (a retest result, a re-triaged finding) is reflected explicitly,
// never silently.
func (a *API) engagementOutcomeRecompute(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.EngagementOutcomes == nil {
		writeErr(w, http.StatusServiceUnavailable, "the outcome ledger requires Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	o, err := a.d.EngagementOutcomes.Recompute(ctx, id)
	if err != nil {
		writeRecomputeErr(w, err)
		return
	}
	if a.d.Bus != nil {
		payload := map[string]any{
			"recompute_count": o.RecomputeCount,
			"computed_at":     o.ComputedAt,
		}
		if o.RecomputedAt != nil {
			payload["recomputed_at"] = *o.RecomputedAt
		}
		a.d.Bus.Publish(events.ActivityEvent{
			Type:         events.TypeEngagementOutcomeRecomputed,
			Source:       events.SourceOperator,
			Status:       events.StatusCompleted,
			EngagementID: id,
			Payload:      payload,
		})
	}
	writeJSON(w, http.StatusOK, o)
}

// writeRecomputeErr answers a failed recompute: 404 when the engagement is
// missing, 409 when it is still open (there is nothing to recompute yet), and
// 500 for a store failure.
func writeRecomputeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, "engagement not found")
	case errors.Is(err, pgdb.ErrEngagementNotClosed):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}
