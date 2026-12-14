package detevents

import (
	"context"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/selfdetect"
)

// SelfDetectability assesses how detectable an engagement's own recorded
// activity was: which imported rules its traffic would trip and which of the
// harness's footprint indicators appear in it, under the global opsec posture.
func (c *Collector) SelfDetectability(ctx context.Context, packs *pgdb.DetectionPacks, engagementID int64) (selfdetect.Report, error) {
	events, err := c.Events(ctx, engagementID)
	if err != nil {
		return selfdetect.Report{}, err
	}
	stored, err := packs.EvaluableRules(ctx, "")
	if err != nil {
		return selfdetect.Report{}, err
	}
	rules := make([]selfdetect.Rule, 0, len(stored))
	for _, r := range stored {
		rules = append(rules, selfdetect.Rule{UID: r.RuleUID, Title: r.Title, Techniques: r.Techniques, Body: r.Body})
	}
	posture, _ := opsecprofile.ResolveGlobal()
	return selfdetect.Assess(events, rules, opsecprofile.All(), posture), nil
}
