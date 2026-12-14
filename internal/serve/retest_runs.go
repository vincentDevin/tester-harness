package serve

import (
	"context"

	"go.uber.org/zap"

	"tester-harness/internal/events"
)

// interruptRetests marks the retest runs a previous process left running as
// interrupted: none of them can still be running.
func interruptRetests(ctx context.Context, runs interface {
	Interrupt(ctx context.Context) (int64, error)
}, log *zap.Logger) {
	n, err := runs.Interrupt(ctx)
	switch {
	case err != nil:
		log.Warn("Could not mark the retest runs a restart cut short", zap.Error(err))
	case n > 0:
		log.Info("Marked retest runs a restart cut short as interrupted", zap.Int64("runs", n))
	}
}

// retestStarts starts a retest engagement's run once its Rules of
// Engagement are applied: signed, and taken up by its sessions and sandboxes.
type retestStarts struct {
	retests interface {
		StartSigned(ctx context.Context, engagementID int64) (bool, error)
	}
	bus events.Bus
	log *zap.Logger
}

func (r retestStarts) run(ctx context.Context) {
	ch, cancel := r.bus.Subscribe(events.Filter{Type: events.TypeRoEApplied})
	defer cancel()
	for {
		select {
		case ev := <-ch:
			r.handle(ctx, ev)
		case <-ctx.Done():
			return
		}
	}
}

func (r retestStarts) handle(ctx context.Context, ev events.ActivityEvent) {
	started, err := r.retests.StartSigned(ctx, ev.EngagementID)
	switch {
	case err != nil:
		r.log.Warn("A signed retest could not start", zap.Int64("engagement_id", ev.EngagementID), zap.Error(err))
	case started:
		r.log.Info("A signed retest started", zap.Int64("engagement_id", ev.EngagementID))
	}
}
