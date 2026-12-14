package httpapi

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"tester-harness/internal/assetgraph"
	pgdb "tester-harness/internal/database/postgres"
)

// The engagement's asset graph, derived when asked.
func TestEngagementAssetGraphRoute(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	h := New(f.deps).Handler()
	id, _, err := f.deps.Engagements.RecordFinding(context.Background(), pgdb.RecordFindingInput{EngagementID: f.eng.ID,
		TargetID: f.eng.TargetID, Title: "Stored XSS", Severity: "HIGH", Fingerprint: "fp-graph", Evidence: map[string]any{"target": "app.example.com"}})
	if err != nil {
		t.Fatal(err)
	}
	g := mustOK[assetgraph.Graph](t, h, "/api/engagements/"+f.id+"/asset-graph")
	if g.EngagementID != f.eng.ID || len(g.Nodes) == 0 || g.Edges == nil || g.Notice == "" {
		t.Fatalf("graph = %+v", g)
	}
	var found bool
	for _, n := range g.Nodes {
		found = found || n.ID == "finding:"+strconv.FormatInt(id, 10) && n.Unattached && n.Target == "app.example.com"
	}
	if !found {
		t.Errorf("the finding, unattached with no host discovered, is not on the graph: %+v", g.Nodes)
	}

	for path, want := range map[string]int{
		"/api/engagements/x/asset-graph":              http.StatusBadRequest,
		"/api/engagements/999999/asset-graph":         http.StatusNotFound,
		"/api/engagements/" + f.id + "/asset-graph?x": http.StatusOK,
	} {
		if rec := get(h, path); rec.Code != want {
			t.Errorf("GET %s = %d, want %d", path, rec.Code, want)
		}
	}
	if rec := get(New(Deps{}).Handler(), "/api/engagements/1/asset-graph"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("no Postgres = %d", rec.Code)
	}
}
