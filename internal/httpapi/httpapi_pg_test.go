package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

func get(h http.Handler, path string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
	return rec
}

func TestAPIReadsRealData(t *testing.T) {
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)

	eng := pgdb.NewEngagements(pool)
	eng.SetTargets(pgdb.NewTargets(pool))
	started, err := eng.Start(ctx, pgdb.Engagement{
		Name: "api-test", Target: "web.example", RoleID: "Default",
		Scope: json.RawMessage(`{"cidrs":["10.0.0.0/24"]}`),
	})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}

	h := New(Deps{
		Engagements: eng,
		Activity:    pgdb.NewActivityEvents(pool),
		Detections:  pgdb.NewDetectionResults(pool),
		Attempts:    pgdb.NewExploitAttempts(pool),
		Campaign:    pgdb.NewCampaignTechniques(pool),
		Hosts:       pgdb.NewDiscoveredHosts(pool),
		Jobs:        pgdb.NewScheduledJobs(pool),
		JobRuns:     pgdb.NewJobRuns(pool),
		Bus:         events.NewMemBusWithDrain(nil, 10, events.DrainConfig{}, zap.NewNop()),
	}).Handler()

	id := strconv.FormatInt(started.ID, 10)

	if rec := get(h, "/api/engagements"); rec.Code != 200 || !strings.Contains(rec.Body.String(), "api-test") {
		t.Fatalf("list engagements = %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/engagements/"+id); rec.Code != 200 || !strings.Contains(rec.Body.String(), "api-test") {
		t.Fatalf("get engagement = %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/engagements/999999"); rec.Code != 404 {
		t.Errorf("missing engagement = %d, want 404", rec.Code)
	}
	if rec := get(h, "/api/engagements/"+id+"/findings"); rec.Code != 200 {
		t.Errorf("findings = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/engagements/"+id+"/coverage"); rec.Code != 200 {
		t.Errorf("coverage = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/engagements/"+id+"/detection"); rec.Code != 200 {
		t.Errorf("detection = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/vulnerabilities?engagement_id="+id); rec.Code != 200 {
		t.Errorf("vulnerabilities = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/activity"); rec.Code != 200 {
		t.Errorf("activity = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/audit/verify"); rec.Code != 200 {
		t.Errorf("audit = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/engagements/"+id+"/hosts"); rec.Code != 200 {
		t.Errorf("hosts = %d: %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, "/api/jobs"); rec.Code != 200 {
		t.Errorf("jobs = %d: %s", rec.Code, rec.Body.String())
	}
}
