package serve

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

// A sandbox-routed call is admitted only once its running state is written;
// when it cannot be, the refusal is recorded instead, best effort.
func TestAdmissionIsWrittenBeforeTheCallRuns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	acts := pgdb.NewActivityEvents(pool)
	bus := events.NewMemBusWithDrain(activitySink{store: acts}, 16, events.DrainConfig{WriteTimeout: time.Second}, zap.NewNop())
	defer bus.Close(time.Second)
	admit := admission(bus, nil)
	info := toolapi.ExecInfo{Source: events.SourceAgent, Exec: &toolapi.ToolExecution{ID: "exec-1", ToolName: "nmap", Status: "running"}}

	if err := admit(ctx, info); err != nil {
		t.Fatalf("admission = %v", err)
	}
	var status string
	if err := pool.QueryRow(ctx, `SELECT status FROM harness.activity_events WHERE event_id = 'exec-1'`).Scan(&status); err != nil || status != "running" {
		t.Fatalf("the admission was not written before the call: %q, %v", status, err)
	}

	if _, err := pool.Exec(ctx, `ALTER TABLE harness.activity_events ADD CONSTRAINT refuse_writes CHECK (false) NOT VALID`); err != nil {
		t.Fatal(err)
	}
	info.Exec.ID = "exec-2"
	if err := admit(ctx, info); err == nil {
		t.Fatal("admitted a call whose admission could not be written")
	}
	var refused bool
	for _, ev := range bus.Recent(events.Filter{Type: events.TypeScopeViolation}) {
		refused = refused || (ev.Payload["rule"] == "audit_unavailable" && !ev.Persisted)
	}
	if !refused || bus.Stats().DurableFailed != 2 {
		t.Errorf("refusal published = %v, durable failures = %d (the admission and its refusal)", refused, bus.Stats().DurableFailed)
	}

	// Without a durable bus there is nothing to enforce.
	if err := admission(&recBus{}, nil)(ctx, info); err != nil {
		t.Errorf("a bus that cannot write refused the call: %v", err)
	}
}

func TestInstanceStarted(t *testing.T) {
	ev := instanceStarted(map[string]bool{"require_operator_signature": true})
	if ev.Type != events.TypeInstanceStarted || ev.Payload["version"] == "" || ev.Payload["require_operator_signature"] != true ||
		!events.IsAccountability(ev.Type) {
		t.Errorf("instance_started = %+v", ev)
	}
	bus := &recBus{}
	publishDurable(context.Background(), bus, ev)
	if len(bus.evs) != 1 {
		t.Error("a bus that cannot write did not publish")
	}
}
