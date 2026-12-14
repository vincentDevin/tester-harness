package detection

import (
	"context"
	"errors"
	"time"
)

// Manual is the operator-entered detection source.
type Manual struct {
	Adjudication ManualAdjudication
}

// ManualAdjudication is what the operator recorded for one attempt.
type ManualAdjudication struct {
	Detected bool

	AlertRef   string
	Severity   string
	ObservedAt time.Time

	Ambiguous bool

	By string
}

// ErrManualNeedsAlertRef refuses a manual detected verdict without an alert.
var ErrManualNeedsAlertRef = errors.New("detection: a manual 'detected' verdict must cite an alert reference")

// Name returns the source name.
func (Manual) Name() string { return SourceManual }

// Query returns the operator’s recorded adjudication as an answer.
func (m Manual) Query(_ context.Context, q Query) (Answer, error) {
	if m.Adjudication.Detected && m.Adjudication.AlertRef == "" {
		return Answer{Status: QueryError, Err: ErrManualNeedsAlertRef.Error()}, ErrManualNeedsAlertRef
	}

	ans := Answer{
		Status:        QueryAnswered,
		CoveredFrom:   q.AttemptExecutedAt,
		CoveredTo:     q.AttemptExecutedAt,
		SourceVersion: "human",
	}
	if !m.Adjudication.Detected {

		return ans, nil
	}

	observed := m.Adjudication.ObservedAt
	if observed.IsZero() {
		observed = q.AttemptExecutedAt
	}
	ans.Alerts = []Alert{{
		Ref:        m.Adjudication.AlertRef,
		Severity:   m.Adjudication.Severity,
		ObservedAt: observed,
		Exact:      !m.Adjudication.Ambiguous,
	}}
	return ans, nil
}
