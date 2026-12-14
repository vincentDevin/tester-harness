// Package detection adjudicates whether an exploit attempt was caught by the
// defender. A Source — manual operator entry, or a Wazuh SIEM — answers a Query
// about alerts for a given asset, ATT&CK technique and time window, and
// Adjudicate maps that Answer to a verdict (detected, missed, partial or
// unknown), where "unknown" means the source could not be queried over the
// window and is never scored as a miss.
package detection

import (
	"context"
	"time"
)

const (
	// VerdictUnknown means the source could not judge the attempt.
	VerdictUnknown  = "unknown"
	VerdictDetected = "detected"
	VerdictMissed   = "missed"
	VerdictPartial  = "partial"
)

const (
	// QueryAnswered means the source answered the query.
	QueryAnswered    = "answered"
	QueryUnreachable = "unreachable"
	QueryError       = "error"
)

const (
	// SourceManual is the operator-entered detection source.
	SourceManual = "manual"
	SourceWazuh  = "wazuh"
	// SourceEvaluated runs imported/generated rules over the engagement's own
	// recorded evidence — a verdict with no external SIEM at all.
	SourceEvaluated = "evaluated"
)

// Match bases: how a detected/partial verdict was reached. A marker match is
// exact (the attempt's correlation marker appeared in the alert); a technique
// match is an alert whose rule is annotated with the attempt's ATT&CK
// technique; time_and_host is an alert correlated only by when and where, which
// may be ambient noise.
const (
	BasisMarker      = "marker"
	BasisTechnique   = "technique"
	BasisTimeAndHost = "time_and_host"
)

// Query asks a detection source about alerts for one attempt.
type Query struct {
	Asset string

	// EngagementID scopes a source that reads the engagement's own records
	// (the evaluated source); the manual and SIEM sources key on the asset.
	EngagementID int64

	ATTCKTechniqueID string

	From time.Time
	To   time.Time

	AttemptExecutedAt time.Time

	CorrelationSalt string

	SaltPlanted bool
}

// Alert is one detection alert returned by a source.
type Alert struct {
	Ref string

	Severity string

	ObservedAt time.Time

	// Exact is set when the attempt's correlation marker was found in the
	// alert: the strongest basis for a detection.
	Exact bool

	// RuleID and RuleName identify the detection rule that fired, when the
	// source reports them.
	RuleID   string
	RuleName string

	// Techniques are the ATT&CK ids the alert's rule is annotated with.
	Techniques []string
}

// Answer is a source response: what it covered and which alerts it found.
type Answer struct {
	Status string

	Err string

	CoveredFrom time.Time
	CoveredTo   time.Time

	Alerts []Alert

	SourceVersion string
}

// Source queries a detection system for alerts about an attempt.
type Source interface {
	Name() string

	Query(ctx context.Context, q Query) (Answer, error)
}
