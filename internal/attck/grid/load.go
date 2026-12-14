package grid

import (
	"context"
	"strings"

	pgdb "tester-harness/internal/database/postgres"
)

// Stores are the records an engagement's grid is derived from. A nil store
// contributes nothing, and a store that fails to read is charted as empty: the
// grid is a best-effort view, never a reason to fail the caller.
type Stores struct {
	Campaign     *pgdb.CampaignTechniques
	Attempts     *pgdb.ExploitAttempts
	Detections   *pgdb.DetectionResults
	Observations *pgdb.TechniqueObservations
	Findings     *pgdb.Engagements
}

// ForEngagement loads an engagement's records and derives its grid. The
// declared campaign is augmented with the techniques its findings, attempts
// and observations carry, so an engagement with no declared campaign still
// charts everything that exercised a technique.
func ForEngagement(ctx context.Context, s Stores, engagementID int64) Grid {
	var planned []string
	if s.Campaign != nil {
		planned, _ = s.Campaign.IDs(ctx, engagementID)
	}
	var attempts []pgdb.ExploitAttempt
	if s.Attempts != nil {
		attempts, _ = s.Attempts.ListForEngagement(ctx, engagementID, 1000)
	}
	var detections []pgdb.DetectionResult
	if s.Detections != nil {
		detections, _ = s.Detections.ListForEngagement(ctx, engagementID, 2000)
	}
	var observations []pgdb.TechniqueObservation
	if s.Observations != nil {
		observations, _ = s.Observations.ListForEngagement(ctx, engagementID, 2000)
	}
	return Derive(Facts{
		EngagementID: engagementID,
		Campaign:     augmentCampaign(planned, findingTechniques(ctx, s.Findings, engagementID), attemptTechniques(attempts), observedTechniques(observations)),
		Planned:      planned,
		Observations: observations,
		Detections:   detections,
	})
}

// findingTechniques returns the ATT&CK technique ids tagged on an engagement's
// findings (ListFindings omits them, so this uses SearchFindings).
func findingTechniques(ctx context.Context, findings *pgdb.Engagements, engagementID int64) []string {
	if findings == nil {
		return nil
	}
	items, _, err := findings.SearchFindings(ctx, pgdb.FindingFilter{EngagementID: &engagementID, Limit: 500})
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(items))
	for _, f := range items {
		if f.ATTCKTechniqueID != "" {
			out = append(out, f.ATTCKTechniqueID)
		}
	}
	return out
}

func attemptTechniques(attempts []pgdb.ExploitAttempt) []string {
	out := make([]string, 0, len(attempts))
	for _, a := range attempts {
		out = append(out, a.ATTCKTechniqueID)
	}
	return out
}

func observedTechniques(observations []pgdb.TechniqueObservation) []string {
	out := make([]string, 0, len(observations))
	for _, o := range observations {
		out = append(out, o.ATTCKTechniqueID)
	}
	return out
}

// augmentCampaign unions the declared campaign with further technique ids,
// case-insensitively de-duplicated (Derive re-normalizes). Order is preserved:
// the declared campaign first, then each further list in turn.
func augmentCampaign(campaign []string, more ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, ids := range append([][]string{campaign}, more...) {
		for _, id := range ids {
			id = strings.TrimSpace(id)
			key := strings.ToUpper(id)
			if id == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, id)
		}
	}
	return out
}
