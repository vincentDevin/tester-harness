package builtin

import (
	"context"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"

	"go.uber.org/zap"
)

// recomputeFindingPriority re-decides a finding's priority after a change to its
// signals (it was just recorded, or an exploit proved it) and publishes
// finding_priority_changed when the decision moves. It is best-effort: a
// priority failure is logged and swallowed, because recording or confirming a
// finding must never fail on a downstream decision.
func recomputeFindingPriority(ctx context.Context, store *pgdb.FindingPriority, bus events.Bus, logger *zap.Logger, engagementID, findingID int64) {
	if store == nil {
		return
	}
	ch, err := store.Recompute(ctx, findingID)
	if err != nil {
		if logger != nil {
			logger.Warn("finding priority recompute failed",
				zap.Int64("finding_id", findingID), zap.Error(err))
		}
		return
	}
	if !ch.Changed {
		return
	}
	publishFindingPriorityChanged(ctx, bus, engagementID, ch)
}

func publishFindingPriorityChanged(ctx context.Context, bus events.Bus, engagementID int64, ch pgdb.PriorityChange) {
	if bus == nil {
		return
	}
	source, connID := eventOrigin(ctx)
	from := ""
	if ch.Previous != nil {
		from = string(ch.Previous.Outcome)
	}
	bus.Publish(events.ActivityEvent{
		Type:         events.TypeFindingPriorityChanged,
		Source:       source,
		ConnID:       connID,
		Status:       events.StatusCompleted,
		EngagementID: engagementID,
		CreatedAt:    createdAtOr(ch.Current.ComputedAt),
		Payload: map[string]any{
			events.PayloadFindingID:     ch.FindingID,
			events.PayloadFromOutcome:   from,
			events.PayloadToOutcome:     string(ch.Current.Outcome),
			events.PayloadChangedInputs: ch.ChangedInputs,
		},
	})
}
