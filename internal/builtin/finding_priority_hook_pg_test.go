package builtin

import (
	"context"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"

	"go.uber.org/zap"
)

func TestFindingPriorityHookPublishesOnChange(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	bus := &covABus{}
	engs := covAEngagements(pool)
	fp := pgdb.NewFindingPriority(pool)
	ctx, eng := covABound(t, pool, "hook", "hook.example.com", `{}`)

	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID,
		TargetID:     eng.TargetID,
		Title:        "RCE",
		Severity:     "HIGH",
		Fingerprint:  "hook-fp",
		CVSSVector:   "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	// The first recompute establishes a baseline and publishes the change.
	recomputeFindingPriority(ctx, fp, bus, zap.NewNop(), eng.ID, fid)
	evs := bus.ofType(events.TypeFindingPriorityChanged)
	if len(evs) != 1 {
		t.Fatalf("finding_priority_changed events = %d, want 1", len(evs))
	}
	ev := evs[0]
	if ev.EngagementID != eng.ID {
		t.Errorf("event engagement = %d, want %d", ev.EngagementID, eng.ID)
	}
	if ev.Payload[events.PayloadFindingID] != fid {
		t.Errorf("payload finding_id = %v, want %d", ev.Payload[events.PayloadFindingID], fid)
	}
	if ev.Payload[events.PayloadFromOutcome] != "" {
		t.Errorf("a first decision has no prior outcome, got from = %v", ev.Payload[events.PayloadFromOutcome])
	}
	if to, _ := ev.Payload[events.PayloadToOutcome].(string); to == "" {
		t.Error("payload has no target outcome")
	}

	// A second recompute over unchanged signals publishes nothing new.
	recomputeFindingPriority(ctx, fp, bus, zap.NewNop(), eng.ID, fid)
	if n := len(bus.ofType(events.TypeFindingPriorityChanged)); n != 1 {
		t.Fatalf("an unchanged recompute published again: %d events, want 1", n)
	}
}

func TestFindingPriorityHookNilStoreIsNoop(t *testing.T) {
	t.Parallel()
	bus := &covABus{}
	// A nil store (Postgres not configured) must not panic or publish.
	recomputeFindingPriority(context.Background(), nil, bus, zap.NewNop(), 1, 1)
	if n := len(bus.ofType(events.TypeFindingPriorityChanged)); n != 0 {
		t.Errorf("nil-store recompute published %d events, want 0", n)
	}
}
