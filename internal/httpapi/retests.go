package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/retest"
	"tester-harness/internal/roe"
)

// Retests sets up and starts retests (retest.Service).
type Retests interface {
	Open(ctx context.Context, baselineID int64, findingIDs []int64, requestedBy string) (pgdb.RetestRun, pgdb.RoEDocument, error)
	Start(ctx context.Context, runID int64, secrets map[string]string) error
}

// RetestReader reads retests (pgdb.RetestRuns).
type RetestReader interface {
	Get(ctx context.Context, id int64) (pgdb.RetestRun, error)
	Results(ctx context.Context, runID int64) ([]pgdb.RetestResult, error)
	ForEngagement(ctx context.Context, engagementID int64) ([]pgdb.RetestRun, error)
}

type retestRequest struct {
	FindingIDs  []int64 `json:"finding_ids"`
	RequestedBy string  `json:"requested_by"`
}

// engagementRetestOpen sets up a retest of the engagement's findings: a
// planned retest engagement with a Rules of Engagement draft to sign.
func (a *API) engagementRetestOpen(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	var req retestRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Retests == nil {
		writeErr(w, http.StatusServiceUnavailable, "retests need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	run, draft, err := a.d.Retests.Open(ctx, id, req.FindingIDs, actorOr(req.RequestedBy))
	if err != nil {
		writeRetestErr(w, err)
		return
	}
	a.publish(retest.Opened(run, draft))
	writeJSON(w, http.StatusCreated, map[string]any{"retest": run, "roe_draft": draft, "next": retest.Next(run)})
}

// engagementRetests lists an engagement's retests, and a retest engagement's
// own run.
func (a *API) engagementRetests(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid engagement id")
		return
	}
	if a.d.RetestRuns == nil {
		writeErr(w, http.StatusServiceUnavailable, "retests need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	runs, err := a.d.RetestRuns.ForEngagement(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"retests": runs})
}

// retestGet returns a retest run and what it showed about each finding.
func (a *API) retestGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid retest id")
		return
	}
	if a.d.RetestRuns == nil {
		writeErr(w, http.StatusServiceUnavailable, "retests need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	run, err := a.d.RetestRuns.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "retest not found")
		return
	}
	results, err := a.d.RetestRuns.Results(ctx, id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"retest": run, "results": results, "next": nextFor(run)})
}

func nextFor(run pgdb.RetestRun) string {
	if run.Status != pgdb.RetestPending {
		return ""
	}
	return retest.Next(run)
}

type retestStartRequest struct {
	// Secrets are the values the run's checks need, held for the run only.
	Secrets map[string]string `json:"secrets"`
}

// retestStart starts a retest whose Rules of Engagement are signed, with the
// secrets its checks need. The secrets are never stored or echoed.
func (a *API) retestStart(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid retest id")
		return
	}
	var req retestStartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if a.d.Retests == nil || a.d.RetestRuns == nil {
		writeErr(w, http.StatusServiceUnavailable, "retests need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if err := a.d.Retests.Start(ctx, id, req.Secrets); err != nil {
		writeRetestErr(w, err)
		return
	}
	run, err := a.d.RetestRuns.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "retest not found")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"retest": run})
}

func writeRetestErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, retest.ErrNotRetestable), errors.Is(err, retest.ErrSecretsMissing), errors.Is(err, roe.ErrInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, retest.ErrNoSignedBaseline), errors.Is(err, retest.ErrNothingToRetest), errors.Is(err, retest.ErrRoEUnsigned),
		errors.Is(err, pgdb.ErrRetestUnauthorized), errors.Is(err, pgdb.ErrRetestNotPending):
		writeErr(w, http.StatusConflict, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}
