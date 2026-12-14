package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

// TestEngagementOutcomeRoutes pins the read and recompute surfaces: the stored
// ledger is returned (404 when there is none), and the recompute advances the
// row's counter, never silently.
func TestEngagementOutcomeRoutes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)

	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	outcomes := pgdb.NewEngagementOutcomes(pool)
	h := New(Deps{
		Engagements:        engs,
		EngagementOutcomes: outcomes,
		Bus:                events.NewMemBusWithDrain(nil, 10, events.DrainConfig{}, zap.NewNop()),
	}).Handler()

	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "outcome-api", Target: "outcome-api.example.com"})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	id := strconv.FormatInt(eng.ID, 10)

	// No ledger yet (still open): 404, and recomputing an open engagement is a 409.
	if rec := get(h, "/api/engagements/"+id+"/outcome"); rec.Code != http.StatusNotFound {
		t.Errorf("open engagement outcome = %d, want 404: %s", rec.Code, rec.Body.String())
	}
	openRec := httptest.NewRecorder()
	h.ServeHTTP(openRec, httptest.NewRequest(http.MethodPost, "/api/engagements/"+id+"/outcome/recompute", nil))
	if openRec.Code != http.StatusConflict {
		t.Errorf("recompute open engagement = %d, want 409: %s", openRec.Code, openRec.Body.String())
	}

	if _, _, err := engs.FinishWithOutcome(ctx, eng.ID, "complete", nil, outcomes); err != nil {
		t.Fatalf("FinishWithOutcome = %v", err)
	}
	if rec := get(h, "/api/engagements/"+id+"/outcome"); rec.Code != http.StatusOK {
		t.Fatalf("outcome = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/engagements/999999/outcome"); rec.Code != http.StatusNotFound {
		t.Errorf("missing engagement outcome = %d, want 404", rec.Code)
	}

	recompute := func() *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/engagements/"+id+"/outcome/recompute", nil))
		return rec
	}
	decodeCount := func(rec *httptest.ResponseRecorder) int {
		t.Helper()
		var got struct {
			RecomputeCount int `json:"recompute_count"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode recompute %q: %v", rec.Body.String(), err)
		}
		return got.RecomputeCount
	}

	if rec := recompute(); rec.Code != http.StatusOK {
		t.Fatalf("recompute = %d: %s", rec.Code, rec.Body.String())
	} else if n := decodeCount(rec); n != 1 {
		t.Errorf("first recompute count = %d, want 1", n)
	}
	if rec := recompute(); rec.Code != http.StatusOK {
		t.Fatalf("second recompute = %d: %s", rec.Code, rec.Body.String())
	} else if n := decodeCount(rec); n != 2 {
		t.Errorf("second recompute count = %d, want 2", n)
	}

	// Recomputing a missing engagement is a 404, not a 500.
	miss := httptest.NewRecorder()
	h.ServeHTTP(miss, httptest.NewRequest(http.MethodPost, "/api/engagements/999999/outcome/recompute", nil))
	if miss.Code != http.StatusNotFound {
		t.Errorf("recompute missing engagement = %d, want 404: %s", miss.Code, miss.Body.String())
	}
}

// TestEngagementOutcomeRouteErrors covers the guards: an unparseable id is a
// 400, and a deployment without an outcomes store is a 503.
func TestEngagementOutcomeRouteErrors(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)

	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	withOutcomes := New(Deps{Engagements: engs, EngagementOutcomes: pgdb.NewEngagementOutcomes(pool)}).Handler()
	withoutOutcomes := New(Deps{Engagements: engs}).Handler()

	if rec := get(withOutcomes, "/api/engagements/notanumber/outcome"); rec.Code != http.StatusBadRequest {
		t.Errorf("unparseable outcome id = %d, want 400", rec.Code)
	}
	if rec := get(withoutOutcomes, "/api/engagements/1/outcome"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("outcome without a store = %d, want 503", rec.Code)
	}
	post := func(h http.Handler, path string) *httptest.ResponseRecorder {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, nil))
		return rec
	}
	if rec := post(withOutcomes, "/api/engagements/notanumber/outcome/recompute"); rec.Code != http.StatusBadRequest {
		t.Errorf("unparseable recompute id = %d, want 400", rec.Code)
	}
	if rec := post(withoutOutcomes, "/api/engagements/1/outcome/recompute"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("recompute without a store = %d, want 503", rec.Code)
	}
}
