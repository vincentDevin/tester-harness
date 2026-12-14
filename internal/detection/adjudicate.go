package detection

import (
	"fmt"
	"strings"
	"time"
)

// Result is the adjudicated detection verdict and the facts behind it.
type Result struct {
	Verdict     string
	QueryStatus string
	QueryError  string

	WindowFrom time.Time
	WindowTo   time.Time

	AlertRef      string
	AlertSeverity string
	AlertCount    int
	ObservedAt    time.Time

	// RuleID and RuleName identify the detection rule the verdict rests on, and
	// MatchBasis how it was reached (marker, technique or time_and_host); empty
	// when no alert supported the verdict.
	RuleID     string
	RuleName   string
	MatchBasis string

	SourceVersion string

	Reason string
}

// Adjudicate maps a source answer to a verdict, never counting unknown as a miss.
func Adjudicate(q Query, ans Answer, err error) Result {
	res := Result{
		Verdict:       VerdictUnknown,
		QueryStatus:   ans.Status,
		QueryError:    ans.Err,
		WindowFrom:    ans.CoveredFrom,
		WindowTo:      ans.CoveredTo,
		SourceVersion: ans.SourceVersion,
	}

	if err != nil {
		res.QueryStatus = QueryUnreachable
		res.QueryError = err.Error()
		res.Reason = "the detection source could not be queried, so nothing can be concluded about " +
			"whether this was detected"
		return res.withoutAlerts()
	}
	if ans.Status != QueryAnswered {
		if res.QueryStatus == "" {
			res.QueryStatus = QueryError
		}
		if res.QueryError == "" {
			res.QueryError = "the source reported it could not answer"
		}
		res.Reason = "the detection source did not answer (" + res.QueryStatus + "), so the absence of " +
			"an alert means nothing"
		return res.withoutAlerts()
	}

	if ans.CoveredFrom.IsZero() || ans.CoveredTo.IsZero() {
		res.Reason = "the source answered but did not say which window it covered, so a miss cannot be " +
			"distinguished from a query that looked in the wrong place"
		return res.withoutAlerts()
	}
	if q.AttemptExecutedAt.Before(ans.CoveredFrom) || q.AttemptExecutedAt.After(ans.CoveredTo) {
		res.Reason = fmt.Sprintf(
			"the source covered %s–%s, which does not contain the attempt at %s; a miss cannot be "+
				"concluded from a window that does not include what we did",
			ans.CoveredFrom.UTC().Format(time.RFC3339),
			ans.CoveredTo.UTC().Format(time.RFC3339),
			q.AttemptExecutedAt.UTC().Format(time.RFC3339))
		return res.withoutAlerts()
	}

	if len(ans.Alerts) == 0 {
		res.Verdict = VerdictMissed
		res.Reason = "the source was queried over a window covering the attempt and reported no alerts"
		return res.withoutAlerts()
	}

	res.AlertCount = len(ans.Alerts)
	best, basis := pickAlert(ans.Alerts, q.ATTCKTechniqueID)
	res.AlertRef = best.Ref
	res.AlertSeverity = best.Severity
	res.ObservedAt = best.ObservedAt
	res.RuleID = best.RuleID
	res.RuleName = best.RuleName
	res.MatchBasis = basis

	if best.Ref == "" {
		res.Verdict = VerdictPartial
		res.MatchBasis = BasisTimeAndHost
		res.Reason = "an alert fired in the window but the source returned no reference for it, so the " +
			"detection cannot be cited"
		return res
	}
	switch basis {
	case BasisMarker:
		res.Verdict = VerdictDetected
		res.Reason = "the source reported an alert carrying this attempt's correlation marker"
	case BasisTechnique:
		res.Verdict = VerdictDetected
		res.Reason = "the source reported an alert whose rule is annotated with this attempt's ATT&CK technique"
	default:
		res.Verdict = VerdictPartial
		res.Reason = "an alert fired in the window on this asset, but the correlation rests on time and " +
			"host alone and may be ambient noise rather than a detection of this technique"
	}
	return res
}

// pickAlert chooses the alert that best supports a verdict and the basis for
// it: a marker match (exact) first, then an alert whose rule is annotated with
// the attempt's ATT&CK technique, otherwise the earliest alert, correlated by
// time and host alone.
func pickAlert(alerts []Alert, technique string) (Alert, string) {
	var marker, tech []Alert
	for _, a := range alerts {
		switch {
		case a.Exact:
			marker = append(marker, a)
		case technique != "" && hasTechnique(a.Techniques, technique):
			tech = append(tech, a)
		}
	}
	if len(marker) > 0 {
		return earliest(marker), BasisMarker
	}
	if len(tech) > 0 {
		return earliest(tech), BasisTechnique
	}
	return earliest(alerts), BasisTimeAndHost
}

func hasTechnique(techniques []string, want string) bool {
	want = strings.TrimSpace(want)
	for _, t := range techniques {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

func (r Result) withoutAlerts() Result {
	r.AlertRef = ""
	r.AlertSeverity = ""
	r.AlertCount = 0
	r.ObservedAt = time.Time{}
	if r.QueryStatus != QueryAnswered {

		r.WindowFrom = time.Time{}
		r.WindowTo = time.Time{}
	}
	return r
}

func earliest(alerts []Alert) Alert {
	best := alerts[0]
	for _, a := range alerts[1:] {
		if best.ObservedAt.IsZero() || (!a.ObservedAt.IsZero() && a.ObservedAt.Before(best.ObservedAt)) {
			best = a
		}
	}
	return best
}
