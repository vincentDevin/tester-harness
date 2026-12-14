package serve

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

func TestDeviationEvents(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "deviation-events", Target: "app.example.com", Status: pgdb.EngagementPlanned})
	if err != nil {
		t.Fatal(err)
	}
	roes := pgdb.NewRoEs(pool)
	if _, err := roes.SaveDraft(ctx, eng.ID, json.RawMessage(`{"scope":{"hostnames":["app.example.com"]},"deviation":{"max_approved":3}}`), "", "agent"); err != nil {
		t.Fatal(err)
	}
	signed, err := roes.Sign(ctx, pgdb.SignRoEInput{EngagementID: eng.ID, SignedBy: "op", Attestation: "ok"})
	if err != nil {
		t.Fatal(err)
	}
	bus := &recBus{}
	store := pgdb.NewApprovals(pool)
	store.SetAudit(approvalAudit, publisher(bus))
	req, err := store.Create(ctx, pgdb.CreateApprovalInput{EngagementID: eng.ID, ToolName: "hydra", Reason: "no rule decided it",
		Rule: "intercept_ask", RoEID: signed.RoE.ID, Deviation: "tool", ExpiresAt: time.Now().Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	if ev := bus.evs[0]; ev.Type != events.TypeApprovalRequested || ev.Payload[events.PayloadDeviation] != "tool" {
		t.Errorf("requested = %+v", ev)
	}
	if _, err := store.Decide(ctx, req.ID, true, "alice", "one-off"); err != nil {
		t.Fatal(err)
	}
	deviations := func() (out []events.ActivityEvent) {
		for _, ev := range bus.evs {
			if ev.Type == events.TypeDeviationApproved {
				out = append(out, ev)
			}
		}
		return out
	}
	got := deviations()
	if len(got) != 1 || !got[0].Persisted || got[0].Payload["approved"] != 1 || got[0].Payload["max"] != 3 ||
		got[0].Payload[events.PayloadRoEID] != signed.RoE.ID || got[0].Payload[events.PayloadDecidedBy] != "alice" {
		t.Fatalf("deviation_approved = %+v", got)
	}

	// A denied deviation, or an approval on script, records no deviation.
	for _, c := range []struct {
		deviation string
		approve   bool
	}{{"tool", false}, {"", true}} {
		req, err := store.Create(ctx, pgdb.CreateApprovalInput{EngagementID: eng.ID, ToolName: "hydra", Reason: "r", Rule: "intercept_ask",
			RoEID: signed.RoE.ID, Deviation: c.deviation, ExpiresAt: time.Now().Add(time.Minute)})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.Decide(ctx, req.ID, c.approve, "alice", ""); err != nil {
			t.Fatal(err)
		}
	}
	if got := deviations(); len(got) != 1 {
		t.Errorf("deviation events: %+v", got)
	}
}
