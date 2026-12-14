package httpapi

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

// An attempt reads back with its cause and the agent's notes beside it.
func TestAttemptReadsWithCauseAndNotes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dsn := pgtest.Acquire(t)
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "api-attempt", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	attempts, notes := pgdb.NewExploitAttempts(pool), pgdb.NewAttemptNotes(pool)
	att, err := attempts.Record(ctx, pgdb.RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "app.example.com", Technique: "t",
		Mode: pgdb.AttemptModeExecuted, Outcome: pgdb.OutcomeRefused, FailureCause: "policy", FailureBasis: "gate:out_of_scope"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := notes.Add(ctx, eng.ID, att.ID, "out of scope by design", ""); err != nil {
		t.Fatal(err)
	}
	path := "/api/exploits/attempts/" + strconv.FormatInt(att.ID, 10)
	read := func(d Deps) map[string]any {
		t.Helper()
		rec := get(New(d).Handler(), path)
		var body map[string]any
		if rec.Code != 200 || json.Unmarshal(rec.Body.Bytes(), &body) != nil {
			t.Fatalf("%s = %d %s", path, rec.Code, rec.Body.String())
		}
		return body
	}
	body := read(Deps{Engagements: engs, Attempts: attempts, AttemptNotes: notes})
	agentNotes, _ := body["agent_notes"].([]any)
	if body["failure_cause"] != "policy" || body["failure_basis"] != "gate:out_of_scope" || len(agentNotes) != 1 {
		t.Errorf("attempt = %v", body)
	}
	if agentNotes, _ := read(Deps{Engagements: engs, Attempts: attempts})["agent_notes"].([]any); agentNotes == nil || len(agentNotes) != 0 {
		t.Errorf("without the notes store, agent_notes = %v", agentNotes)
	}
	// The attempt reads, but its notes cannot: the read fails rather than
	// showing the attempt without them.
	other, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	other.Close()
	if rec := get(New(Deps{Engagements: engs, Attempts: attempts, AttemptNotes: pgdb.NewAttemptNotes(other)}).Handler(), path); rec.Code != 500 {
		t.Errorf("with the notes unreadable = %d", rec.Code)
	}
}
