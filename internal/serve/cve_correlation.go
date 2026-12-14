package serve

import (
	"context"

	"go.uber.org/zap"

	"tester-harness/internal/events"
)

// cveCorrelation matches discovered services to CVE data when either side
// changes: an engagement's after its discovery sweep, and every open
// engagement's after an import. It reads stored data and sends nothing to
// any target.
type cveCorrelation struct {
	matches interface {
		Correlate(ctx context.Context, engagementID int64) (int, error)
		OpenEngagements(ctx context.Context) ([]int64, error)
	}
	bus events.Bus
	log *zap.Logger
}

func (c cveCorrelation) run(ctx context.Context) {
	sweeps, stopSweeps := c.bus.Subscribe(events.Filter{Type: events.TypeDiscoverySweep})
	defer stopSweeps()
	imports, stopImports := c.bus.Subscribe(events.Filter{Type: events.TypeCVEImported})
	defer stopImports()
	for {
		select {
		case ev := <-sweeps:
			if ev.EngagementID != 0 {
				c.correlate(ctx, ev.EngagementID)
			}
		case <-imports:
			ids, err := c.matches.OpenEngagements(ctx)
			if err != nil {
				c.log.Warn("Could not list the engagements to match imported CVE data against", zap.Error(err))
				continue
			}
			for _, id := range ids {
				c.correlate(ctx, id)
			}
		case <-ctx.Done():
			return
		}
	}
}

func (c cveCorrelation) correlate(ctx context.Context, engagementID int64) {
	n, err := c.matches.Correlate(ctx, engagementID)
	if err != nil {
		c.log.Warn("Matching CVE data to an engagement's services failed", zap.Int64("engagement_id", engagementID), zap.Error(err))
		return
	}
	if n > 0 {
		c.log.Info("Matched CVE data to an engagement's services", zap.Int64("engagement_id", engagementID), zap.Int("matches", n))
	}
}
