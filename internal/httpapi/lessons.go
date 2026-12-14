package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/learning"
)

// Lessons derives, reads and decides lesson candidates. Adoption is the only
// path that bumps a methodology version, and it needs a signed envelope over
// exactly the subject the current facts derive.
type Lessons interface {
	Get(ctx context.Context, id int64) (pgdb.Lesson, error)
	List(ctx context.Context, filter pgdb.LessonFilter) ([]pgdb.Lesson, error)
	Derive(ctx context.Context, by string) ([]pgdb.Lesson, error)
	PrepareAdoption(ctx context.Context, id, candidateID, baselineID int64, operator, keyID, attestation string, at time.Time) (pgdb.PreparedSignoff, error)
	Adopt(ctx context.Context, id, candidateID, baselineID int64, envelope attest.Envelope) (pgdb.Lesson, error)
	Reject(ctx context.Context, id int64, by, rationale string) (pgdb.Lesson, error)
	Rollback(ctx context.Context, id int64, by string) (pgdb.Lesson, error)
	LearningEnabled() bool
}

// Methodology reads the versioned tunable surfaces.
type Methodology interface {
	ActiveAll(ctx context.Context) (map[string]pgdb.MethodologyVersion, error)
	History(ctx context.Context, surface string) ([]pgdb.MethodologyVersion, error)
}

// lessonList returns lessons filtered by status and surface.
func (a *API) lessonList(w http.ResponseWriter, r *http.Request) {
	if a.d.Lessons == nil {
		writeErr(w, http.StatusServiceUnavailable, "lessons need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	items, err := a.d.Lessons.List(ctx, pgdb.LessonFilter{
		Status:  r.URL.Query().Get("status"),
		Surface: r.URL.Query().Get("surface"),
		Limit:   qInt(r, "limit", 100),
	})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"lessons": items, "learning_enabled": a.d.Lessons.LearningEnabled()})
}

// lessonGet returns one lesson with its stored evidence.
func (a *API) lessonGet(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid lesson id")
		return
	}
	if a.d.Lessons == nil {
		writeErr(w, http.StatusServiceUnavailable, "lessons need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	l, err := a.d.Lessons.Get(ctx, id)
	if err != nil {
		writeLookupErr(w, err, "no such lesson")
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// lessonDerive computes candidates from the closed engagements' recorded
// findings and stores the ones not already present.
func (a *API) lessonDerive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		By string `json:"by"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	if a.d.Lessons == nil {
		writeErr(w, http.StatusServiceUnavailable, "lessons need Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	derived, err := a.d.Lessons.Derive(ctx, actorOr(req.By))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeLessonDerived, Title: fmt.Sprintf("%d lesson candidate(s) derived from closed engagements", len(derived)),
		Payload: map[string]any{"count": len(derived)},
	})
	writeJSON(w, http.StatusOK, map[string]any{"lessons": derived, "count": len(derived)})
}

// lessonAdoptionRequest is the prepare and adopt payload.
type lessonAdoptionRequest struct {
	BenchmarkRunID int64            `json:"benchmark_run_id"`
	BaselineRunID  int64            `json:"baseline_run_id"`
	Operator       string           `json:"operator"`
	KeyID          string           `json:"key_id"`
	Attestation    string           `json:"attestation"`
	Envelope       *attest.Envelope `json:"envelope"`
}

// lessonAdoptPrepare builds the statement the operator signs to adopt a lesson.
func (a *API) lessonAdoptPrepare(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid lesson id")
		return
	}
	if a.d.Lessons == nil {
		writeErr(w, http.StatusServiceUnavailable, "lessons need Postgres")
		return
	}
	var req lessonAdoptionRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	p, err := a.d.Lessons.PrepareAdoption(ctx, id, req.BenchmarkRunID, req.BaselineRunID,
		req.Operator, req.KeyID, req.Attestation, time.Time{})
	if err != nil {
		writeLessonErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"statement": p.Statement, "canonical": string(p.Canonical), "sha256": p.SHA256, "summary": p.Summary,
	})
}

// lessonAdopt applies a signed adoption.
func (a *API) lessonAdopt(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid lesson id")
		return
	}
	if a.d.Lessons == nil {
		writeErr(w, http.StatusServiceUnavailable, "lessons need Postgres")
		return
	}
	var req lessonAdoptionRequest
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
	l, err := a.d.Lessons.Adopt(ctx, id, req.BenchmarkRunID, req.BaselineRunID, *req.Envelope)
	if err != nil {
		writeLessonErr(w, err)
		return
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeLessonAdopted, Title: fmt.Sprintf("Lesson #%d adopted: %s now v%d", l.ID, l.Surface, derefVersion(l.AdoptedVersion)),
		Payload: map[string]any{events.PayloadLessonID: l.ID, events.PayloadSurface: l.Surface,
			events.PayloadVersion: derefVersion(l.AdoptedVersion), "by": l.DecidedBy, "signoff_id": l.SignoffID},
	})
	writeJSON(w, http.StatusOK, l)
}

// lessonReject closes a lesson as rejected.
func (a *API) lessonReject(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid lesson id")
		return
	}
	if a.d.Lessons == nil {
		writeErr(w, http.StatusServiceUnavailable, "lessons need Postgres")
		return
	}
	var req struct {
		By        string `json:"by"`
		Rationale string `json:"rationale"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	l, err := a.d.Lessons.Reject(ctx, id, actorOr(req.By), req.Rationale)
	if err != nil {
		writeLessonErr(w, err)
		return
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeLessonRejected, Title: fmt.Sprintf("Lesson #%d rejected", l.ID),
		Payload: map[string]any{events.PayloadLessonID: l.ID, events.PayloadSurface: l.Surface,
			"by": l.DecidedBy, "rationale": l.Rationale},
	})
	writeJSON(w, http.StatusOK, l)
}

// lessonRollback undoes an adopted lesson, moving the surface back one version.
func (a *API) lessonRollback(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt64(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "invalid lesson id")
		return
	}
	if a.d.Lessons == nil {
		writeErr(w, http.StatusServiceUnavailable, "lessons need Postgres")
		return
	}
	var req struct {
		By string `json:"by"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	ctx, cancel := reqCtx(r)
	defer cancel()
	l, err := a.d.Lessons.Rollback(ctx, id, actorOr(req.By))
	if err != nil {
		writeLessonErr(w, err)
		return
	}
	a.publish(events.ActivityEvent{
		Type: events.TypeLessonRolledBack, Title: fmt.Sprintf("Lesson #%d rolled back", l.ID),
		Payload: map[string]any{events.PayloadLessonID: l.ID, events.PayloadSurface: l.Surface,
			"by": l.DecidedBy, "restored_version": l.BaselineVersion},
	})
	writeJSON(w, http.StatusOK, l)
}

// methodologyList returns the active version of every tunable surface.
func (a *API) methodologyList(w http.ResponseWriter, r *http.Request) {
	if a.d.Methodology == nil {
		writeErr(w, http.StatusServiceUnavailable, "methodology needs Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	active, err := a.d.Methodology.ActiveAll(ctx)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"surfaces": active, "tunable": learning.Surfaces(), "immutable": learning.Immutable(),
		"learning_enabled": a.learningEnabled(),
	})
}

func (a *API) learningEnabled() bool {
	return a.d.Lessons != nil && a.d.Lessons.LearningEnabled()
}

// methodologyHistory returns every version of one surface, newest first.
func (a *API) methodologyHistory(w http.ResponseWriter, r *http.Request) {
	surface := r.PathValue("surface")
	if strings.TrimSpace(surface) == "" {
		writeErr(w, http.StatusBadRequest, "invalid surface")
		return
	}
	if a.d.Methodology == nil {
		writeErr(w, http.StatusServiceUnavailable, "methodology needs Postgres")
		return
	}
	ctx, cancel := reqCtx(r)
	defer cancel()
	if !learning.Tunable(surface) {
		writeErr(w, http.StatusBadRequest, "not a tunable methodology surface")
		return
	}
	history, err := a.d.Methodology.History(ctx, surface)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"surface": surface, "versions": history})
}

// writeLessonErr maps the learning errors to the status they deserve.
func writeLessonErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, pgdb.ErrLearningOff):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, pgdb.ErrSignoffRefused):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, pgdb.ErrSignoffStale):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, pgdb.ErrNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	default:
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
	}
}

func derefVersion(v *int) int {
	if v == nil {
		return 0
	}
	return *v
}
