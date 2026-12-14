package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/beacontest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detevents"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

type noBlobs struct{}

func (noBlobs) Get(string) ([]byte, error) { return nil, errors.New("absent") }

func TestDetectionConsoleWithoutPostgres(t *testing.T) {
	t.Parallel()
	h := New(Deps{}).Handler()
	for path, want := range map[string]int{
		"/api/detections/rules":                 http.StatusServiceUnavailable,
		"/api/engagements/1/observations":       http.StatusServiceUnavailable,
		"/api/engagements/x/observations":       http.StatusBadRequest,
		"/api/engagements/1/self-detectability": http.StatusServiceUnavailable,
		"/api/engagements/x/self-detectability": http.StatusBadRequest,
		"/api/engagements/1/beacon-tests":       http.StatusServiceUnavailable,
		"/api/engagements/x/beacon-tests":       http.StatusBadRequest,
		"/api/detections/self/table":            http.StatusOK,
		"/api/beacon/techniques":                http.StatusOK,
	} {
		if code := get(h, path).Code; code != want {
			t.Errorf("GET %s = %d, want %d", path, code, want)
		}
	}
	for path, want := range map[string]int{
		"/api/engagements/1/observations/2/adjudicate": http.StatusServiceUnavailable,
		"/api/engagements/1/observations/x/adjudicate": http.StatusBadRequest,
		"/api/engagements/1/beacon-tests/2/teardown":   http.StatusServiceUnavailable,
		"/api/engagements/1/beacon-tests/x/teardown":   http.StatusBadRequest,
	} {
		if code := call(h, http.MethodPost, path, `{"detected":false}`).Code; code != want {
			t.Errorf("POST %s = %d, want %d", path, code, want)
		}
	}
}

func TestDetectionConsole(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "console", Target: "console.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	observations := pgdb.NewTechniqueObservations(pool)
	detections := pgdb.NewDetectionResults(pool)
	obs, err := observations.Upsert(ctx, pgdb.ObserveInput{EngagementID: eng.ID, Kind: pgdb.ObservationKindBeaconTest, RefID: 1,
		ATTCKTechniqueID: "T1053.003", Asset: "box-a", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	other, _ := observations.Upsert(ctx, pgdb.ObserveInput{EngagementID: eng.ID, Kind: pgdb.ObservationKindToolRun, RefID: 2,
		ATTCKTechniqueID: "T1046", StartedAt: time.Now()})
	if _, err := detections.Record(ctx, pgdb.RecordDetectionInput{EngagementID: eng.ID, ObservationID: other.ID, AttemptExecutedAt: time.Now(),
		ATTCKTechniqueID: "T1046", Source: "manual", Verdict: "detected", QueryStatus: "answered", AlertRef: "a-0"}); err != nil {
		t.Fatal(err)
	}

	var gotArgs map[string]any
	var operator bool
	srv := mcp.NewServer(zap.NewNop())
	srv.RegisterTool(toolapi.Tool{Name: mcp.ToolAdjudicate}, func(ctx context.Context, args map[string]any) (*toolapi.ToolResult, error) {
		gotArgs, operator = args, mcp.IsOperatorCall(ctx)
		if args["alert_ref"] == "refuse" {
			return &toolapi.ToolResult{IsError: true, Content: []toolapi.Content{{Type: "text", Text: "refused"}}}, nil
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: `{"verdict":"detected"}`}}}, nil
	})
	runner := func(context.Context, string, string) (string, error) { return "0", nil }
	pts := pgdb.NewPersistenceTests(pool)
	test, err := pts.Create(ctx, pgdb.PersistenceTest{EngagementID: eng.ID, Box: "box-a", TechniqueID: "linux-cron-beacon", ATTCK: "T1053.003",
		Kind: "persistence", Marker: "m-1", TeardownCmd: "true", ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	h := New(Deps{Engagements: engs, Observations: observations, Detections: detections, Server: srv,
		Packs: pgdb.NewDetectionPacks(pool), EvidenceEvents: detevents.NewCollector(pgdb.NewHTTPExchanges(pool), noBlobs{}, detevents.Sources{}),
		Beacons: beacontest.New(pts, runner, zap.NewNop())}).Handler()
	base := "/api/engagements/" + strconv.FormatInt(eng.ID, 10)

	var list struct {
		Items   []observationVerdicts `json:"items"`
		Pending int                   `json:"pending"`
	}
	if err := json.Unmarshal(get(h, base+"/observations").Body.Bytes(), &list); err != nil || len(list.Items) != 2 || list.Pending != 1 {
		t.Fatalf("observations = %+v (%v), want two with one pending", list, err)
	}

	adj := base + "/observations/" + strconv.FormatInt(obs.ID, 10) + "/adjudicate"
	rec := call(h, http.MethodPost, adj, `{"detected":true,"alert_ref":"a-1","by":"alice"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "detected") || !operator ||
		gotArgs["adjudicated_by"] != "alice" || gotArgs["source"] != "manual" {
		t.Errorf("adjudicate = %d %s, args %v, operator call %v", rec.Code, rec.Body.String(), gotArgs, operator)
	}
	for body, want := range map[string]int{
		`{"detected":true,"alert_ref":"refuse"}`: http.StatusUnprocessableEntity,
		`{"alert_ref":"x"}`:                      http.StatusBadRequest,
		`not json`:                               http.StatusBadRequest,
	} {
		if code := call(h, http.MethodPost, adj, body).Code; code != want {
			t.Errorf("adjudicate %s = %d, want %d", body, code, want)
		}
	}
	if code := call(h, http.MethodPost, "/api/engagements/999999/observations/"+strconv.FormatInt(obs.ID, 10)+"/adjudicate", `{"detected":false}`).Code; code != http.StatusNotFound {
		t.Errorf("observation from another engagement = %d, want 404", code)
	}

	if rec := get(h, "/api/detections/rules?technique=T1059&pack=1"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"items"`) {
		t.Errorf("rules = %d %s", rec.Code, rec.Body.String())
	}
	if rec := get(h, base+"/self-detectability"); rec.Code != http.StatusOK {
		t.Errorf("self-detectability = %d %s", rec.Code, rec.Body.String())
	}
	var tests struct {
		Items []beaconTestView `json:"items"`
	}
	if err := json.Unmarshal(get(h, base+"/beacon-tests").Body.Bytes(), &tests); err != nil || len(tests.Items) != 1 || tests.Items[0].Marker != "m-1" {
		t.Errorf("beacon tests = %+v (%v)", tests, err)
	}
	if code := call(h, http.MethodPost, "/api/engagements/999999/beacon-tests/"+strconv.FormatInt(test.ID, 10)+"/teardown", "").Code; code != http.StatusNotFound {
		t.Errorf("teardown of another engagement's test = %d, want 404", code)
	}
	if rec := call(h, http.MethodPost, base+"/beacon-tests/"+strconv.FormatInt(test.ID, 10)+"/teardown", ""); rec.Code != http.StatusOK {
		t.Errorf("teardown = %d %s", rec.Code, rec.Body.String())
	}

	pool.Close()
	for _, path := range []string{"/api/detections/rules", base + "/observations", base + "/self-detectability", base + "/beacon-tests"} {
		if code := get(h, path).Code; code != http.StatusInternalServerError {
			t.Errorf("GET %s on a closed pool = %d, want 500", path, code)
		}
	}
	if code := call(h, http.MethodPost, base+"/beacon-tests/"+strconv.FormatInt(test.ID, 10)+"/teardown", "").Code; code != http.StatusBadGateway {
		t.Errorf("teardown on a closed pool = %d, want 502", code)
	}
}

func TestDetectionConsoleFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "fail", Target: "fail.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	observations := pgdb.NewTechniqueObservations(pool)
	obs, _ := observations.Upsert(ctx, pgdb.ObserveInput{EngagementID: eng.ID, Kind: pgdb.ObservationKindToolRun, RefID: 1,
		ATTCKTechniqueID: "T1046", StartedAt: time.Now()})
	closed, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	// No adjudicate tool is registered, so the operator's call itself fails.
	h := New(Deps{Engagements: engs, Observations: observations, Detections: pgdb.NewDetectionResults(closed),
		Server: mcp.NewServer(zap.NewNop())}).Handler()
	base := "/api/engagements/" + strconv.FormatInt(eng.ID, 10)
	if code := get(h, base+"/observations").Code; code != http.StatusInternalServerError {
		t.Errorf("verdicts unreadable = %d, want 500", code)
	}
	if code := call(h, http.MethodPost, base+"/observations/"+strconv.FormatInt(obs.ID, 10)+"/adjudicate", `{"detected":false}`).Code; code != http.StatusInternalServerError {
		t.Errorf("tool call failure = %d, want 500", code)
	}
	if code := call(h, http.MethodPost, base+"/observations/999999/adjudicate", `{"detected":false}`).Code; code != http.StatusNotFound {
		t.Errorf("unknown observation = %d, want 404", code)
	}
	if toolText(nil) != "" {
		t.Error("toolText(nil) should be empty")
	}
}
