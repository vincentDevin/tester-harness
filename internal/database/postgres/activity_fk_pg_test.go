package postgres

import (
	"context"
	"strings"
	"testing"
)

// The activity log's engagement_id and target_id are hashed chain columns.
// Deleting a referenced engagement or target must not rewrite sealed rows: the
// foreign keys are ON DELETE RESTRICT, so the delete fails and the record and
// its chain stay intact.
func TestSealedActivityCannotBeRewrittenByDeletes(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()
	store := NewActivityEvents(pool)
	targets := NewTargets(pool)
	target, err := targets.Create(ctx, CreateTargetInput{Name: "records", Kind: "host", PrimaryIdentifier: "records.example"})
	if err != nil {
		t.Fatalf("create target: %v", err)
	}
	engs := NewEngagements(pool)
	engs.SetTargets(targets)
	eng, err := engs.Start(ctx, Engagement{Name: "records", Target: "records.example", Scope: []byte(`{"hostnames":["records.example"]}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	if err := store.Insert(ctx, ActivityEventInsert{
		EventID: "sealed-fk", EventType: "tool_call", Source: "agent", ToolName: "nmap", Status: "completed",
		EngagementID: eng.ID, TargetID: target.ID.String(), Payload: map[string]any{"note": "sealed"},
	}); err != nil {
		t.Fatalf("insert activity: %v", err)
	}
	if n, err := store.SealChain(ctx, 0); err != nil || n != 1 {
		t.Fatalf("seal = (%d, %v), want 1", n, err)
	}
	var beforeHash, beforePayload string
	if err := pool.QueryRow(ctx, `SELECT hash, payload::text FROM harness.activity_events WHERE event_id = 'sealed-fk'`).
		Scan(&beforeHash, &beforePayload); err != nil {
		t.Fatalf("read sealed row: %v", err)
	}

	if _, err := pool.Exec(ctx, `DELETE FROM harness.engagements WHERE id = $1`, eng.ID); err == nil ||
		!strings.Contains(err.Error(), "activity_events") {
		t.Errorf("delete engagement with sealed activity = %v, want a foreign-key refusal naming activity_events", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM harness.targets WHERE id = $1`, target.ID); err == nil {
		t.Error("delete target with sealed activity succeeded")
	}

	var afterHash, afterPayload string
	var afterEng int64
	var afterTarget string
	if err := pool.QueryRow(ctx, `SELECT hash, payload::text, engagement_id, target_id::text FROM harness.activity_events
		WHERE event_id = 'sealed-fk'`).Scan(&afterHash, &afterPayload, &afterEng, &afterTarget); err != nil {
		t.Fatalf("sealed row disappeared or changed: %v", err)
	}
	if afterHash != beforeHash || afterPayload != beforePayload || afterEng != eng.ID || afterTarget != target.ID.String() {
		t.Errorf("sealed row changed: hash %q -> %q, payload %q -> %q, engagement %d -> %d, target %q -> %q",
			beforeHash, afterHash, beforePayload, afterPayload, eng.ID, afterEng, target.ID, afterTarget)
	}
	chain, err := store.VerifyChain(ctx)
	if err != nil || !chain.Intact || chain.Checked != 1 {
		t.Errorf("chain after refused deletes = %+v, %v; want intact with 1 row", chain, err)
	}
}
