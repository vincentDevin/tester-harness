package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/toolapi"
)

func TestEngagementAgents(t *testing.T) {
	t.Parallel()
	f := newPGFixture(t)
	ctx := context.Background()
	if err := pgdb.NewAPIKeys(f.pool).Insert(ctx, pgdb.APIKeyInsert{ID: "ka", Name: "agent-a", KeyPrefix: "th_a", KeyHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := pgdb.NewToolExecutions(f.pool).SaveToolExecution(ctx, &toolapi.ToolExecution{ID: "x1", ToolName: "nmap", Status: "completed",
		StartTime: time.Now(), ConnID: "c1", APIKeyID: "ka", EngagementID: f.eng.ID}); err != nil {
		t.Fatal(err)
	}
	h := New(f.deps).Handler()
	rec := get(h, "/api/engagements/"+f.id+"/agents")
	var got struct {
		Agents []pgdb.AgentActivity `json:"agents"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); rec.Code != http.StatusOK || err != nil || len(got.Agents) != 1 ||
		got.Agents[0].KeyName != "agent-a" || got.Agents[0].ToolCalls != 1 {
		t.Fatalf("agents = %d %s", rec.Code, rec.Body)
	}
	for path, want := range map[string]int{"/api/engagements/x/agents": http.StatusBadRequest, "/api/engagements/999999/agents": http.StatusNotFound} {
		if rec := get(h, path); rec.Code != want {
			t.Errorf("%s = %d, want %d", path, rec.Code, want)
		}
	}
	if rec := get(New(Deps{}).Handler(), "/api/engagements/1/agents"); rec.Code != http.StatusServiceUnavailable {
		t.Errorf("without Postgres = %d", rec.Code)
	}
}
