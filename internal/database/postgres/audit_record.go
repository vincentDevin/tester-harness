package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"tester-harness/internal/events"
)

// ActivityInsertOf is the activity row an event is stored as.
func ActivityInsertOf(ev events.ActivityEvent) ActivityEventInsert {
	created := ev.CreatedAt
	if created.IsZero() {
		created = time.Now()
	}
	return ActivityEventInsert{
		EventID: ev.ID, EventType: ev.Type, Source: ev.Source, ConnID: ev.ConnID, EngagementID: ev.EngagementID,
		TargetID: ev.TargetID, ToolName: ev.ToolName, Status: ev.Status, Title: ev.Title, Severity: ev.Severity,
		DurationMS: ev.DurationMS, Payload: ev.Payload, CreatedAt: created,
	}
}

// recordAudit writes the events that record an act inside the act's own
// transaction, under the chain's ordering lock, and returns them marked as
// written for the bus to fan out. An act whose record cannot be written is
// rolled back with it.
func recordAudit(ctx context.Context, tx pgx.Tx, evs []events.ActivityEvent) ([]events.ActivityEvent, error) {
	if len(evs) == 0 {
		return nil, nil
	}
	ins := make([]ActivityEventInsert, len(evs))
	for i := range evs {
		if evs[i].ID == "" {
			evs[i].ID = uuid.NewString()
		}
		if evs[i].CreatedAt.IsZero() {
			evs[i].CreatedAt = time.Now()
		}
		evs[i].Persisted = true
		ins[i] = ActivityInsertOf(evs[i])
	}
	if err := insertActivityTx(ctx, tx, ins); err != nil {
		return nil, fmt.Errorf("record the audit trail: %w", err)
	}
	return evs, nil
}
