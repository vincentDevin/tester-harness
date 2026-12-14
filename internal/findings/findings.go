// Package findings holds the triage model of a finding: its statuses, which
// of them still count, and who may move a finding from one to another.
package findings

import (
	"fmt"
	"strings"
)

// Statuses a finding can be in.
const (
	Open          = "open"
	Confirmed     = "confirmed"
	Remediated    = "remediated"
	AcceptedRisk  = "accepted_risk"
	FalsePositive = "false_positive"
)

// Evidence grades describe how well established a finding is, independently
// of its severity and priority.
const (
	// GradeVerified is shown directly by a record (a response body, file,
	// command output) the report or its evidence holds.
	GradeVerified = "verified"
	// GradeCorrelated has verified facts but infers the link from timing or a
	// fingerprint.
	GradeCorrelated = "correlated"
	// GradeReported is a fact an agent reported without a direct record.
	GradeReported = "reported"
	// GradeNotEstablished has not been established and must never be presented
	// as confirmed.
	GradeNotEstablished = "not_established"
)

// EvidenceGrades lists every evidence grade, most established first.
var EvidenceGrades = []string{GradeVerified, GradeCorrelated, GradeReported, GradeNotEstablished}

// ValidEvidenceGrade reports whether grade is a known evidence grade.
func ValidEvidenceGrade(grade string) bool {
	for _, g := range EvidenceGrades {
		if grade == g {
			return true
		}
	}
	return false
}

// Who moves a finding.
const (
	// ActorOperator is a person, by typed name or signed decision.
	ActorOperator = "operator"
	// ActorExploit is an exploit attempt whose proof held.
	ActorExploit = "exploit"
	// ActorRetest is a retest run that re-checked the finding.
	ActorRetest = "retest"
)

// Active reports whether a finding in this status still counts: it is open
// or confirmed, so reports, retests and the priority queue include it.
func Active(status string) bool { return status == Open || status == Confirmed }

// Closed reports whether a finding is out of the counts: remediated, or
// dismissed as an accepted risk or a false positive.
func Closed(status string) bool {
	return status == Remediated || status == AcceptedRisk || status == FalsePositive
}

// Dismissed reports whether a finding was set aside by a decision rather
// than fixed.
func Dismissed(status string) bool { return status == AcceptedRisk || status == FalsePositive }

// moves lists, per actor, the statuses a finding may go to from each status.
var moves = map[string]map[string][]string{
	ActorOperator: {
		Open:          {Confirmed, Remediated, AcceptedRisk, FalsePositive},
		Confirmed:     {Remediated, AcceptedRisk, FalsePositive},
		Remediated:    {Open},
		AcceptedRisk:  {Open},
		FalsePositive: {Open},
	},
	ActorExploit: {
		Open:       {Confirmed},
		Remediated: {Confirmed},
	},
	ActorRetest: {
		Open:       {Remediated},
		Confirmed:  {Remediated},
		Remediated: {Remediated, Confirmed},
	},
}

// Allowed returns nil when actor may move a finding from one status to
// another. fixVerified says a retest has verified the finding's fix: an
// operator may withdraw a fix claim only until then.
func Allowed(actor, from, to string, fixVerified bool) error {
	byFrom, ok := moves[actor]
	if !ok {
		return fmt.Errorf("unknown actor %q", actor)
	}
	for _, t := range byFrom[from] {
		if t != to {
			continue
		}
		if actor == ActorOperator && from == Remediated && to == Open && fixVerified {
			return fmt.Errorf("the fix was verified by a retest; only a retest can reopen it")
		}
		return nil
	}
	return fmt.Errorf("%s cannot move a finding from %s to %s", actor, from, to)
}

// IsRegression reports whether the move reopens a fixed finding.
func IsRegression(from, to string) bool { return from == Remediated && to == Confirmed }

// NeedsSignature reports whether an operator's move must be signed when
// operator signatures are required: setting a finding aside removes it from
// every count, and so does undoing that.
func NeedsSignature(from, to string) bool {
	return Dismissed(to) || (Dismissed(from) && to == Open)
}

// SeverityRank orders severities, most severe highest: critical 4, high 3,
// medium 2, low 1, and 0 for informational or anything else.
func SeverityRank(severity string) int {
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	}
	return 0
}
