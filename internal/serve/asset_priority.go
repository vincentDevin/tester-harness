package serve

import (
	"context"

	"github.com/google/uuid"
	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// assetPriority re-decides findings when an input to their priority changes
// outside them: the operator replaced an engagement's or a target's asset
// classes, or a signed RoE did; or a known exploited catalogue was imported.
// Each decision that moves is published as finding_priority_changed; the
// history keeps the earlier one.
type assetPriority struct {
	store *pgdb.FindingPriority
	bus   events.Bus
	log   *zap.Logger
}

func (a assetPriority) run(ctx context.Context) {
	if a.store == nil || a.bus == nil {
		return
	}
	ch, cancel := a.bus.Subscribe(events.Filter{Type: events.TypeAssetClassesChanged})
	defer cancel()
	imports, stopImports := a.bus.Subscribe(events.Filter{Type: events.TypeCVEImported})
	defer stopImports()
	for {
		select {
		case ev := <-ch:
			a.handle(ctx, ev)
		case ev := <-imports:
			if ev.Payload["format"] == "kev" {
				a.knownExploited(ctx)
			}
		case <-ctx.Done():
			return
		}
	}
}

// knownExploited re-decides the findings that name a CVE, after a known
// exploited catalogue changed what is exploited in the wild.
func (a assetPriority) knownExploited(ctx context.Context) {
	moved, err := a.store.RecomputeNamingCVEs(ctx)
	if err != nil {
		a.log.Warn("Re-deciding findings after a known exploited catalogue import failed", zap.Error(err))
	}
	a.publish(moved)
}

func (a assetPriority) handle(ctx context.Context, ev events.ActivityEvent) {
	var (
		moved []pgdb.PriorityChange
		err   error
	)
	switch {
	case ev.EngagementID != 0:
		moved, err = a.store.RecomputeEngagement(ctx, ev.EngagementID)
	case ev.TargetID != "":
		id, perr := uuid.Parse(ev.TargetID)
		if perr != nil {
			return
		}
		moved, err = a.store.RecomputeTarget(ctx, id)
	}
	if err != nil {
		a.log.Warn("Re-deciding findings after an asset class change failed",
			zap.Int64("engagement_id", ev.EngagementID), zap.String("target_id", ev.TargetID), zap.Error(err))
	}
	a.publish(moved)
}

// publish puts each decision that moved on the bus.
func (a assetPriority) publish(moved []pgdb.PriorityChange) {
	for _, c := range moved {
		from := ""
		if c.Previous != nil {
			from = string(c.Previous.Outcome)
		}
		a.bus.Publish(events.ActivityEvent{
			Type: events.TypeFindingPriorityChanged, Source: events.SourceSystem, Status: events.StatusCompleted,
			EngagementID: c.EngagementID, CreatedAt: c.Current.ComputedAt,
			Payload: map[string]any{
				events.PayloadFindingID: c.FindingID, events.PayloadFromOutcome: from,
				events.PayloadToOutcome: string(c.Current.Outcome), events.PayloadChangedInputs: c.ChangedInputs,
			},
		})
	}
}
