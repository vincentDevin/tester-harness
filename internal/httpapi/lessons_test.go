package httpapi

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// stubLessons serves canned lessons and failures, and records decisions.
type stubLessons struct {
	items    []pgdb.Lesson
	lessons  map[int64]pgdb.Lesson
	enabled  bool
	err      error
	gotBy    string
	gotEnv   *attest.Envelope
	gotAdopt []int64
}

func (s *stubLessons) Get(_ context.Context, id int64) (pgdb.Lesson, error) {
	if s.err != nil {
		return pgdb.Lesson{}, s.err
	}
	if l, ok := s.lessons[id]; ok {
		return l, nil
	}
	return pgdb.Lesson{}, pgdb.ErrNotFound
}

func (s *stubLessons) List(context.Context, pgdb.LessonFilter) ([]pgdb.Lesson, error) {
	return s.items, s.err
}

func (s *stubLessons) Derive(context.Context, string) ([]pgdb.Lesson, error) {
	return s.items, s.err
}

func (s *stubLessons) PrepareAdoption(_ context.Context, id, candidateID, baselineID int64, _, _, _ string, _ time.Time) (pgdb.PreparedSignoff, error) {
	if s.err != nil {
		return pgdb.PreparedSignoff{}, s.err
	}
	s.gotAdopt = []int64{id, candidateID, baselineID}
	return pgdb.PreparedSignoff{SHA256: "abc", Summary: "adopt it"}, nil
}

func (s *stubLessons) Adopt(_ context.Context, id, candidateID, baselineID int64, env attest.Envelope) (pgdb.Lesson, error) {
	if s.err != nil {
		return pgdb.Lesson{}, s.err
	}
	s.gotEnv = &env
	s.gotAdopt = []int64{id, candidateID, baselineID}
	l := pgdb.Lesson{ID: id, Status: pgdb.LessonAdopted, Surface: "catalogue_profile"}
	v := 2
	l.AdoptedVersion = &v
	return l, nil
}

func (s *stubLessons) Reject(_ context.Context, id int64, by, rationale string) (pgdb.Lesson, error) {
	if s.err != nil {
		return pgdb.Lesson{}, s.err
	}
	s.gotBy = by
	return pgdb.Lesson{ID: id, Status: pgdb.LessonRejected, DecidedBy: by, Rationale: rationale}, nil
}

func (s *stubLessons) Rollback(_ context.Context, id int64, by string) (pgdb.Lesson, error) {
	if s.err != nil {
		return pgdb.Lesson{}, s.err
	}
	s.gotBy = by
	return pgdb.Lesson{ID: id, Status: pgdb.LessonRolledBack, DecidedBy: by}, nil
}

func (s *stubLessons) LearningEnabled() bool { return s.enabled }

// stubMethodology serves canned active versions and history.
type stubMethodology struct {
	active  map[string]pgdb.MethodologyVersion
	history []pgdb.MethodologyVersion
	err     error
}

func (s *stubMethodology) ActiveAll(context.Context) (map[string]pgdb.MethodologyVersion, error) {
	return s.active, s.err
}

func (s *stubMethodology) History(context.Context, string) ([]pgdb.MethodologyVersion, error) {
	return s.history, s.err
}

func lessonsHandler(lessons *stubLessons) http.Handler {
	return New(Deps{Lessons: lessons, Methodology: &stubMethodology{
		active: map[string]pgdb.MethodologyVersion{"catalogue_profile": {Surface: "catalogue_profile", Version: 1, Active: true}},
	}, Bus: &recordedBus{}, Logger: zap.NewNop()}).Handler()
}

// TestLessonRoutes pins the happy paths and the actor/evidence propagation.
func TestLessonRoutes(t *testing.T) {
	t.Parallel()
	stub := &stubLessons{
		enabled: true,
		items:   []pgdb.Lesson{{ID: 1, Status: pgdb.LessonCandidate}},
		lessons: map[int64]pgdb.Lesson{1: {ID: 1, Status: pgdb.LessonCandidate}},
	}
	h := lessonsHandler(stub)
	if rec := get(h, "/api/lessons?status=candidate"); rec.Code != http.StatusOK {
		t.Fatalf("list = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/lessons/1"); rec.Code != http.StatusOK {
		t.Errorf("get = %d", rec.Code)
	}
	if rec := postJSON(t, h, "/api/lessons/derive", map[string]any{"by": "alice"}); rec.Code != http.StatusOK {
		t.Errorf("derive = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, h, "/api/lessons/1/adopt/prepare", map[string]any{
		"benchmark_run_id": 2, "baseline_run_id": 3, "operator": "alice", "key_id": "k", "attestation": "a",
	}); rec.Code != http.StatusOK {
		t.Errorf("prepare = %d: %s", rec.Code, rec.Body.String())
	}
	rec := postJSON(t, h, "/api/lessons/1/adopt", map[string]any{
		"benchmark_run_id": 2, "baseline_run_id": 3,
		"envelope": map[string]any{"payloadType": "application/vnd.tester-harness.statement+json", "payload": "e30=", "signatures": []any{}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("adopt = %d: %s", rec.Code, rec.Body.String())
	}
	if stub.gotEnv == nil {
		t.Error("adopt did not pass the envelope")
	}
	if rec := postJSON(t, h, "/api/lessons/1/reject", map[string]any{"by": "bob", "rationale": "no"}); rec.Code != http.StatusOK {
		t.Errorf("reject = %d", rec.Code)
	}
	if stub.gotBy != "bob" {
		t.Errorf("reject actor = %q, want bob", stub.gotBy)
	}
	if rec := postJSON(t, h, "/api/lessons/1/rollback", map[string]any{"by": "carol"}); rec.Code != http.StatusOK {
		t.Errorf("rollback = %d", rec.Code)
	}
	if rec := get(h, "/api/methodology"); rec.Code != http.StatusOK {
		t.Errorf("methodology = %d", rec.Code)
	}
	if rec := get(h, "/api/methodology/catalogue_profile"); rec.Code != http.StatusOK {
		t.Errorf("history = %d", rec.Code)
	}
	if rec := get(h, "/api/methodology/scope"); rec.Code != http.StatusBadRequest {
		t.Errorf("immutable surface history = %d, want 400", rec.Code)
	}
}

// TestLessonRouteErrors pins the status mapping and the refusal surfaces.
func TestLessonRouteErrors(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err  error
		want int
	}{
		"learning off": {pgdb.ErrLearningOff, http.StatusForbidden},
		"refused":      {pgdb.ErrSignoffRefused, http.StatusForbidden},
		"stale":        {pgdb.ErrSignoffStale, http.StatusConflict},
		"not found":    {pgdb.ErrNotFound, http.StatusNotFound},
		"other":        {errors.New("bad"), http.StatusUnprocessableEntity},
	} {
		t.Run(name, func(t *testing.T) {
			h := lessonsHandler(&stubLessons{err: tc.err})
			if rec := postJSON(t, h, "/api/lessons/1/adopt/prepare", map[string]any{"benchmark_run_id": 1, "baseline_run_id": 2}); rec.Code != tc.want {
				t.Errorf("prepare = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if rec := postJSON(t, h, "/api/lessons/1/adopt", map[string]any{
				"benchmark_run_id": 1, "baseline_run_id": 2,
				"envelope": map[string]any{"payload": "e30=", "signatures": []any{}},
			}); rec.Code != tc.want && tc.want != http.StatusNotFound {
				// Adopt re-reads the lesson first only through the stub, which
				// returns the error directly.
				t.Errorf("adopt = %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
			}
			if rec := postJSON(t, h, "/api/lessons/1/reject", map[string]any{}); rec.Code != tc.want && tc.want != http.StatusNotFound {
				t.Errorf("reject = %d, want %d", rec.Code, tc.want)
			}
			if rec := postJSON(t, h, "/api/lessons/1/rollback", map[string]any{}); rec.Code != tc.want && tc.want != http.StatusNotFound {
				t.Errorf("rollback = %d, want %d", rec.Code, tc.want)
			}
		})
	}

	// Malformed requests and invalid ids are 400s before any store call.
	stub := &stubLessons{enabled: true, lessons: map[int64]pgdb.Lesson{1: {ID: 1}}}
	h := lessonsHandler(stub)
	if rec := get(h, "/api/lessons/nope"); rec.Code != http.StatusBadRequest {
		t.Errorf("GET /api/lessons/nope = %d, want 400", rec.Code)
	}
	for _, path := range []string{"/api/lessons/nope/adopt", "/api/lessons/nope/reject", "/api/lessons/nope/rollback"} {
		if rec := postJSON(t, h, path, map[string]any{}); rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s = %d, want 400", path, rec.Code)
		}
	}
	raw := httptest.NewRecorder()
	h.ServeHTTP(raw, httptest.NewRequest(http.MethodPost, "/api/lessons/1/adopt", strings.NewReader("{")))
	if raw.Code != http.StatusBadRequest {
		t.Errorf("malformed adopt = %d, want 400", raw.Code)
	}
	if rec := postJSON(t, h, "/api/lessons/1/adopt", map[string]any{"benchmark_run_id": 1, "baseline_run_id": 2}); rec.Code != http.StatusBadRequest {
		t.Errorf("adopt without an envelope = %d, want 400", rec.Code)
	}

	// No store is a 503 on every surface.
	noDB := New(Deps{}).Handler()
	for _, path := range []string{"/api/lessons", "/api/lessons/1", "/api/methodology", "/api/methodology/catalogue_profile"} {
		if rec := get(noDB, path); rec.Code != http.StatusServiceUnavailable {
			t.Errorf("GET %s = %d, want 503", path, rec.Code)
		}
	}
	if rec := postJSON(t, noDB, "/api/lessons/derive", nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("derive without postgres = %d, want 503", rec.Code)
	}

	// Store failures on the read surfaces are 500s.
	broken := lessonsHandler(&stubLessons{err: errors.New("down")})
	if rec := get(broken, "/api/lessons"); rec.Code != http.StatusInternalServerError {
		t.Errorf("list = %d, want 500", rec.Code)
	}
	if rec := get(broken, "/api/lessons/1"); rec.Code != http.StatusInternalServerError {
		t.Errorf("get = %d, want 500", rec.Code)
	}
	if rec := postJSON(t, broken, "/api/lessons/derive", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("derive = %d, want 500", rec.Code)
	}
	brokenMethodology := New(Deps{Methodology: &stubMethodology{err: errors.New("down")}}).Handler()
	if rec := get(brokenMethodology, "/api/methodology"); rec.Code != http.StatusInternalServerError {
		t.Errorf("methodology = %d, want 500", rec.Code)
	}
	if rec := get(brokenMethodology, "/api/methodology/catalogue_profile"); rec.Code != http.StatusInternalServerError {
		t.Errorf("history = %d, want 500", rec.Code)
	}
}

// TestLessonDerivePublishes pins the derivation event and the no-body path.
func TestLessonDerivePublishes(t *testing.T) {
	t.Parallel()
	bus := &recordedBus{}
	stub := &stubLessons{items: []pgdb.Lesson{{ID: 1}, {ID: 2}}}
	h := New(Deps{Lessons: stub, Bus: bus}).Handler()
	if rec := postJSON(t, h, "/api/lessons/derive", nil); rec.Code != http.StatusOK {
		t.Fatalf("derive = %d: %s", rec.Code, rec.Body.String())
	}
	if len(bus.published) != 1 || bus.published[0].Type != events.TypeLessonDerived {
		t.Errorf("events = %+v, want one derivation event", bus.published)
	}
}

func TestLessonAdoptEventCarriesVersion(t *testing.T) {
	t.Parallel()
	bus := &recordedBus{}
	stub := &stubLessons{enabled: true, lessons: map[int64]pgdb.Lesson{7: {ID: 7}}}
	h := New(Deps{Lessons: stub, Bus: bus}).Handler()
	rec := postJSON(t, h, "/api/lessons/7/adopt", map[string]any{
		"benchmark_run_id": 1, "baseline_run_id": 2,
		"envelope": map[string]any{"payload": "e30=", "signatures": []any{}},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("adopt = %d: %s", rec.Code, rec.Body.String())
	}
	if len(bus.published) != 1 || bus.published[0].Type != events.TypeLessonAdopted {
		t.Fatalf("events = %+v, want one adoption event", bus.published)
	}
	if bus.published[0].Payload[events.PayloadVersion] != 2 {
		t.Errorf("version = %v, want 2", bus.published[0].Payload[events.PayloadVersion])
	}
}
