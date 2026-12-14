// Package ledger wires the engagement outcome store to the ATT&CK coverage
// grid. It exists as its own package because the grid builds on the postgres
// store package, which therefore cannot import the grid back.
package ledger

import (
	"context"

	"tester-harness/internal/attck/grid"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/outcome"
)

// New returns the outcome store over pool, recording each engagement's
// coverage roll-up as the grid derives it. Both may be nil without Postgres.
func New(pool *pgdb.Pool, engagements *pgdb.Engagements) *pgdb.EngagementOutcomes {
	store := pgdb.NewEngagementOutcomes(pool)
	if store == nil {
		return nil
	}
	store.SetCoverage(func(ctx context.Context, engagementID int64) *outcome.Coverage {
		g := grid.ForEngagement(ctx, grid.Stores{
			Campaign:     pgdb.NewCampaignTechniques(pool),
			Attempts:     pgdb.NewExploitAttempts(pool),
			Detections:   pgdb.NewDetectionResults(pool),
			Observations: pgdb.NewTechniqueObservations(pool),
			Findings:     engagements,
		}, engagementID)
		return &outcome.Coverage{
			Techniques:   g.Summary.CampaignSize,
			Planned:      g.Summary.Planned,
			NotAttempted: g.Summary.NotAttempted,
			Detected:     g.Summary.Detected,
			Missed:       g.Summary.Missed,
			Partial:      g.Summary.Partial,
			Unknown:      g.Summary.Unknown,
		}
	})
	return store
}
