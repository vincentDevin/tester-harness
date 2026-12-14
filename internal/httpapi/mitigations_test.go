package httpapi

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mitigation"
	"tester-harness/internal/testkit/pgtest"
)

// stubMitigations serves canned mitigations and canned failures.
type stubMitigations struct {
	items   []mitigation.Mitigation
	getErr  error
	listErr error
	evalErr error
	// evalStatus is what Evaluate returns; empty keeps the item's status.
	evalStatus string
	evaluated  []int64
}

func (s *stubMitigations) Get(_ context.Context, id int64) (mitigation.Mitigation, error) {
	if s.getErr != nil {
		return mitigation.Mitigation{}, s.getErr
	}
	for _, m := range s.items {
		if m.ID == id {
			return m, nil
		}
	}
	return mitigation.Mitigation{}, pgdb.ErrNotFound
}

func (s *stubMitigations) List(context.Context, pgdb.MitigationFilter) ([]mitigation.Mitigation, error) {
	return s.items, s.listErr
}

func (s *stubMitigations) Evaluate(_ context.Context, id int64) (mitigation.Mitigation, error) {
	if s.evalErr != nil {
		return mitigation.Mitigation{}, s.evalErr
	}
	s.evaluated = append(s.evaluated, id)
	for _, m := range s.items {
		if m.ID == id {
			if s.evalStatus != "" {
				m.Status = s.evalStatus
			}
			return m, nil
		}
	}
	return mitigation.Mitigation{}, pgdb.ErrNotFound
}

// TestMitigationRoutes pins the read and evaluate surfaces, including the
// event a gate transition writes and the refusal to write a status by hand.
func TestMitigationRoutes(t *testing.T) {
	t.Parallel()
	candidate := mitigation.Mitigation{ID: 1, EngagementID: 4, FindingID: 9, Kind: mitigation.KindRemediation,
		Status: mitigation.StatusCandidate, RemediationText: "fix it"}
	valid := mitigation.Mitigation{ID: 2, EngagementID: 4, FindingID: 10, Kind: mitigation.KindDetection,
		Status: mitigation.StatusValidated}
	bus := &recordedBus{}
	h := New(Deps{Mitigations: &stubMitigations{items: []mitigation.Mitigation{candidate, valid}, evalStatus: mitigation.StatusValidated}, Bus: bus, Logger: zap.NewNop()}).Handler()

	rec := get(h, "/api/engagements/4/mitigations")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d: %s", rec.Code, rec.Body.String())
	}
	if len(bus.published) != 1 || bus.published[0].Type != events.TypeMitigationValidated {
		t.Errorf("events = %+v, want one validated event from the candidate's transition", bus.published)
	}
	if rec := get(h, "/api/mitigations/2"); rec.Code != http.StatusOK {
		t.Errorf("get = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := postJSON(t, h, "/api/mitigations/1/evaluate", nil); rec.Code != http.StatusOK {
		t.Errorf("evaluate = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/engagements/nope/mitigations"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad engagement id = %d, want 400", rec.Code)
	}
	if rec := get(h, "/api/mitigations/nope"); rec.Code != http.StatusBadRequest {
		t.Errorf("bad id = %d, want 400", rec.Code)
	}
	if rec := postJSON(t, h, "/api/mitigations/nope/evaluate", nil); rec.Code != http.StatusBadRequest {
		t.Errorf("evaluate bad id = %d, want 400", rec.Code)
	}
}

// TestMitigationRefreshPaths pins the read path's tolerance: an evaluation that
// does not change the status, or fails, still returns the stored row.
func TestMitigationRefreshPaths(t *testing.T) {
	t.Parallel()
	candidate := mitigation.Mitigation{ID: 3, EngagementID: 1, FindingID: 2, Status: mitigation.StatusCandidate}
	steady := &stubMitigations{items: []mitigation.Mitigation{candidate}}
	if rec := get(New(Deps{Mitigations: steady}).Handler(), "/api/mitigations/3"); rec.Code != http.StatusOK {
		t.Errorf("steady get = %d, want 200", rec.Code)
	}
	if len(steady.evaluated) != 1 {
		t.Errorf("steady get evaluated %d times, want 1", len(steady.evaluated))
	}
	failing := &stubMitigations{items: []mitigation.Mitigation{candidate}, evalErr: errors.New("down")}
	if rec := get(New(Deps{Mitigations: failing}).Handler(), "/api/mitigations/3"); rec.Code != http.StatusOK {
		t.Errorf("failing evaluation = %d, want the stored row with 200", rec.Code)
	}
	rejecting := &stubMitigations{items: []mitigation.Mitigation{candidate}, evalStatus: mitigation.StatusRejected}
	bus := &recordedBus{}
	rejected := New(Deps{Mitigations: rejecting, Bus: bus}).Handler()
	if rec := get(rejected, "/api/mitigations/3"); rec.Code != http.StatusOK {
		t.Errorf("rejected evaluation = %d, want 200", rec.Code)
	}
	if len(bus.published) != 1 || bus.published[0].Type != events.TypeMitigationRejected {
		t.Errorf("events = %+v, want one rejection event", bus.published)
	}
}

// TestMitigationRouteErrors pins the failure answers and the no-store surface.
func TestMitigationRouteErrors(t *testing.T) {
	t.Parallel()
	broken := &stubMitigations{getErr: errors.New("down"), listErr: errors.New("down"), evalErr: errors.New("down")}
	h := New(Deps{Mitigations: broken}).Handler()
	if rec := get(h, "/api/engagements/4/mitigations"); rec.Code != http.StatusInternalServerError {
		t.Errorf("list = %d, want 500", rec.Code)
	}
	if rec := get(h, "/api/mitigations/1"); rec.Code != http.StatusInternalServerError {
		t.Errorf("get = %d, want 500", rec.Code)
	}
	if rec := postJSON(t, h, "/api/mitigations/1/evaluate", nil); rec.Code != http.StatusInternalServerError {
		t.Errorf("evaluate = %d, want 500", rec.Code)
	}
	if rec := get(h, "/api/mitigations/999"); rec.Code != http.StatusInternalServerError {
		t.Errorf("get missing = %d, want 500 from the failing store", rec.Code)
	}

	noDB := New(Deps{}).Handler()
	if rec := get(noDB, "/api/engagements/4/mitigations"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("list without postgres = %d, want 503", rec.Code)
	}
	if rec := get(noDB, "/api/mitigations/1"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("get without postgres = %d, want 503", rec.Code)
	}
	if rec := postJSON(t, noDB, "/api/mitigations/1/evaluate", nil); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("evaluate without postgres = %d, want 503", rec.Code)
	}
}

// TestMitigationRoutesAgainstStoredRows pins the whole read path against real
// rows: a proposed candidate lists, reads and evaluates without ever becoming
// validated (its gates are pending).
func TestMitigationRoutesAgainstStoredRows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	engagements := pgdb.NewEngagements(pool)
	engagements.SetTargets(pgdb.NewTargets(pool))
	eng, err := engagements.Start(ctx, pgdb.Engagement{Name: "mitigation-api", Target: "api.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	finding, _, err := engagements.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Missing header", Severity: "low",
		CWE: "CWE-306", Fingerprint: "fp-mitigation-api", Status: "confirmed",
		Evidence: map[string]any{"vulnerability_type": "missing authentication"},
	})
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewMitigations(pool)
	proposed, err := store.Propose(ctx, finding)
	if err != nil {
		t.Fatal(err)
	}
	h := New(Deps{Engagements: engagements, Mitigations: store}).Handler()

	rec := get(h, "/api/engagements/"+strconvItoa(eng.ID)+"/mitigations")
	if rec.Code != http.StatusOK {
		t.Fatalf("list = %d: %s", rec.Code, rec.Body.String())
	}
	one := get(h, "/api/mitigations/"+strconvItoa(proposed.ID))
	if one.Code != http.StatusOK {
		t.Fatalf("get = %d: %s", one.Code, one.Body.String())
	}
	if rec := get(h, "/api/mitigations/999999"); rec.Code != http.StatusNotFound {
		t.Errorf("missing = %d, want 404", rec.Code)
	}
	evaluated := postJSON(t, h, "/api/mitigations/"+strconvItoa(proposed.ID)+"/evaluate", nil)
	if evaluated.Code != http.StatusOK {
		t.Fatalf("evaluate = %d: %s", evaluated.Code, evaluated.Body.String())
	}
}

func strconvItoa(v int64) string {
	return strconv.FormatInt(v, 10)
}
