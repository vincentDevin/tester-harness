package builtin

import (
	"context"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/detevents"
	"tester-harness/internal/sigma"
)

// evaluatedSource is a detection.Source that needs no SIEM: it runs the
// imported Sigma rules over the engagement's own recorded evidence with the
// harness's Sigma-subset evaluator. A rule that fires is an alert carrying that
// rule's id, name and ATT&CK techniques, so Adjudicate reaches a technique-basis
// detection; no rule firing over the covered window is a genuine coverage miss.
type evaluatedSource struct {
	collector *detevents.Collector
	rules     *pgdb.DetectionPacks
}

func (evaluatedSource) Name() string { return detection.SourceEvaluated }

func (e evaluatedSource) Query(ctx context.Context, q detection.Query) (detection.Answer, error) {
	if e.collector == nil || e.rules == nil {
		return detection.Answer{
			Status: detection.QueryUnreachable,
			Err:    "the evaluated source needs recorded evidence and at least one imported rule pack",
		}, nil
	}
	events, err := e.collector.Events(ctx, q.EngagementID)
	if err != nil {
		return detection.Answer{Status: detection.QueryUnreachable, Err: "collect evidence: " + err.Error()}, nil
	}
	rules, err := e.rules.EvaluableRules(ctx, q.ATTCKTechniqueID)
	if err != nil {
		return detection.Answer{Status: detection.QueryUnreachable, Err: "load rules: " + err.Error()}, nil
	}

	var alerts []detection.Alert
	for _, r := range rules {
		parsed, perr := sigma.Parse([]byte(r.Body))
		if perr != nil {
			continue // a rule stored as evaluable that no longer parses is skipped, not fatal
		}
		compiled, cerr := sigma.Compile(parsed)
		if cerr != nil {
			continue
		}
		for _, ev := range events {
			if ok, _ := compiled.Match(ev); ok {
				alerts = append(alerts, detection.Alert{
					Ref:        "evaluated:" + r.RuleUID,
					RuleID:     r.RuleUID,
					RuleName:   r.Title,
					Techniques: r.Techniques,
				})
				break // one alert per rule
			}
		}
	}

	return detection.Answer{
		Status:        detection.QueryAnswered,
		CoveredFrom:   q.From,
		CoveredTo:     q.To,
		Alerts:        alerts,
		SourceVersion: "evaluated",
	}, nil
}
