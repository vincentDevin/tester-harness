// Package outcome models an engagement's outcome ledger: the structured,
// reproducible record of what the engagement produced, at what cost and under
// which methodology. Compute aggregates recorded facts from a Source; nothing
// here judges, summarizes or asks a model.
package outcome

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"tester-harness/internal/findings"
	"tester-harness/internal/priority"
	"tester-harness/internal/proof"
)

// Outcome is one engagement's ledger row, as stored and as read back.
type Outcome struct {
	EngagementID int64 `json:"engagement_id"`

	// What was tested, under which role and posture.
	Target        string `json:"target"`
	TargetVersion string `json:"target_version,omitempty"`
	RoleID        string `json:"role_id,omitempty"`
	Opsec         string `json:"opsec,omitempty"`

	// The signed Rules of Engagement in force when the engagement closed.
	RoEID          *int64 `json:"roe_id,omitempty"`
	RoEContentHash string `json:"roe_content_hash,omitempty"`

	// CampaignTechniques are the ATT&CK techniques the campaign planned.
	CampaignTechniques []string `json:"campaign_techniques"`

	// FindingsByDisposition and FindingsBySeverity count the engagement's
	// findings. Every canonical key is present, zero when unused.
	FindingsByDisposition map[string]int `json:"findings_by_disposition"`
	FindingsBySeverity    map[string]int `json:"findings_by_severity"`

	// Retest is what re-checks of the engagement's findings showed; nil when
	// no retest ran.
	Retest *Retest `json:"retest,omitempty"`

	Attempts Attempts `json:"attempts"`

	// Coverage is the ATT&CK coverage roll-up; nil when the deployment has no
	// coverage source.
	Coverage *Coverage `json:"coverage,omitempty"`

	// ScopeCoverage counts the declared scope tests by state.
	ScopeCoverage map[string]int `json:"scope_coverage"`

	// Cost is what the engagement spent as recorded by its tool runs.
	Cost Cost `json:"cost"`

	// PriorityMix counts each finding's latest action priority; nil when no
	// finding has a decision.
	PriorityMix map[string]int `json:"priority_mix,omitempty"`

	// Mitigations counts the engagement's candidate mitigations by status; nil
	// when none was proposed. Only a gate-validated mitigation is loop evidence.
	Mitigations *Mitigations `json:"mitigations,omitempty"`

	// ComputedAt is when the row was written. The store sets it.
	ComputedAt time.Time `json:"computed_at"`

	// RecomputeCount is how many times the row was rewritten by an explicit
	// recompute (never by a finish or an abort); RecomputedAt is when the last
	// recompute ran. They record that the ledger was recomputed, so a late
	// change is reflected explicitly rather than silently diverging.
	RecomputeCount int        `json:"recompute_count"`
	RecomputedAt   *time.Time `json:"recomputed_at,omitempty"`
}

// Mitigations counts the engagement's candidate mitigations by status.
type Mitigations struct {
	Candidate int `json:"candidate"`
	Validated int `json:"validated"`
	Rejected  int `json:"rejected"`
}

// Subject is the engagement's own description.
type Subject struct {
	Target         string
	TargetVersion  string
	RoleID         string
	Opsec          string
	RoEID          *int64
	RoEContentHash string
}

// Findings counts an engagement's findings by triage status and by severity.
type Findings struct {
	ByDisposition map[string]int
	BySeverity    map[string]int
}

// Retest is what re-checking an engagement's findings showed. Runs counts the
// finished retest runs that re-checked this engagement's findings; each
// finding is counted once, from its latest finished run, so an unfinished run
// or a finding re-checked across runs is never double-counted.
type Retest struct {
	Runs            int `json:"runs"`
	Fixed           int `json:"fixed"`
	StillVulnerable int `json:"still_vulnerable"`
	Regressed       int `json:"regressed"`
	Inconclusive    int `json:"inconclusive"`
	Refused         int `json:"refused"`
	NotRetestable   int `json:"not_retestable"`
}

// Attempts counts exploit attempts by outcome and, for those that did not
// succeed, by failure cause.
type Attempts struct {
	ByOutcome      map[string]int `json:"by_outcome"`
	ByFailureCause map[string]int `json:"by_failure_cause"`
}

// Coverage is an engagement's ATT&CK coverage roll-up: the techniques charted,
// the campaign's planned techniques, and the per-cell states. The roll-up is
// read before the close's transaction (the grid reads through the pool), so it
// is advisory: CoverageAt names when it was read, and a concurrent write can
// make it a slightly earlier snapshot than the facts stored beside it.
type Coverage struct {
	Techniques   int `json:"techniques"`
	Planned      int `json:"planned"`
	NotAttempted int `json:"not_attempted"`
	Detected     int `json:"detected"`
	Missed       int `json:"missed"`
	Partial      int `json:"partial"`
	Unknown      int `json:"unknown"`

	// CoverageAt is when the roll-up was read; zero when there is none.
	CoverageAt time.Time `json:"coverage_at,omitempty"`
}

// Cost is what an engagement's tool runs recorded: a call count and their
// duration. It is deliberately not money.
type Cost struct {
	ToolCalls      int   `json:"tool_calls"`
	ToolDurationMS int64 `json:"tool_duration_ms"`
}

// Source is one engagement's recorded facts. Each method returns one fact;
// Compute never invents a value.
type Source interface {
	EngagementID() int64
	Subject(ctx context.Context) (Subject, error)
	CampaignTechniques(ctx context.Context) ([]string, error)
	Findings(ctx context.Context) (Findings, error)
	Retest(ctx context.Context) (*Retest, error)
	Attempts(ctx context.Context) (Attempts, error)
	Coverage(ctx context.Context) (*Coverage, error)
	ScopeCoverage(ctx context.Context) (map[string]int, error)
	Cost(ctx context.Context) (Cost, error)
	Priorities(ctx context.Context) (map[string]int, error)
	Mitigations(ctx context.Context) (*Mitigations, error)
}

// dispositions are the finding triage statuses the ledger counts.
var dispositions = []string{
	findings.Open, findings.Confirmed, findings.Remediated, findings.AcceptedRisk, findings.FalsePositive,
}

// severities are the finding severities the ledger counts; an empty severity
// is bucketed as "unknown" rather than dropped.
var severities = []string{"critical", "high", "medium", "low", "info", "unknown"}

// attemptOutcomes are the exploit attempt outcomes the ledger counts.
var attemptOutcomes = []string{"planned", "succeeded", "failed", "inconclusive", "refused"}

// scopeStates are the declared scope test states the ledger counts.
var scopeStates = []string{"run", "not_run", "out_of_scope"}

// priorityOutcomes are the action priorities the ledger counts.
var priorityOutcomes = []string{
	string(priority.OutcomeAct), string(priority.OutcomeAttend), string(priority.OutcomeTrack),
}

// causes are the failure causes the ledger counts.
func causes() []string {
	all := proof.Causes()
	out := make([]string, len(all))
	for i, c := range all {
		out[i] = string(c)
	}
	return out
}

// Compute aggregates a source's facts into the engagement's ledger. The same
// facts always yield the same values: campaign techniques are sorted, and every
// canonical key is present, zero when unused.
func Compute(ctx context.Context, src Source) (Outcome, error) {
	subject, err := src.Subject(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read subject: %w", err)
	}
	techniques, err := src.CampaignTechniques(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read campaign techniques: %w", err)
	}
	found, err := src.Findings(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read findings: %w", err)
	}
	retest, err := src.Retest(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read retest results: %w", err)
	}
	attempts, err := src.Attempts(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read attempts: %w", err)
	}
	coverage, err := src.Coverage(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read coverage: %w", err)
	}
	scope, err := src.ScopeCoverage(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read scope coverage: %w", err)
	}
	cost, err := src.Cost(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read cost: %w", err)
	}
	priorities, err := src.Priorities(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read priorities: %w", err)
	}
	mitigations, err := src.Mitigations(ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("read mitigations: %w", err)
	}

	out := Outcome{
		EngagementID:          src.EngagementID(),
		Target:                subject.Target,
		TargetVersion:         subject.TargetVersion,
		RoleID:                subject.RoleID,
		Opsec:                 subject.Opsec,
		RoEID:                 subject.RoEID,
		RoEContentHash:        subject.RoEContentHash,
		CampaignTechniques:    canonicalList(techniques),
		FindingsByDisposition: countOf(dispositions, found.ByDisposition),
		FindingsBySeverity:    countOf(severities, found.BySeverity),
		Retest:                retest,
		Attempts: Attempts{
			ByOutcome:      countOf(attemptOutcomes, attempts.ByOutcome),
			ByFailureCause: countOf(causes(), attempts.ByFailureCause),
		},
		Coverage:      coverage,
		ScopeCoverage: countOf(scopeStates, scope),
		Cost:          cost,
		Mitigations:   mitigations,
	}
	if priorities != nil {
		out.PriorityMix = countOf(priorityOutcomes, priorities)
	}
	return out, nil
}

// canonicalList returns a sorted copy of ids, never nil.
func canonicalList(ids []string) []string {
	out := slices.Clone(ids)
	if out == nil {
		out = []string{}
	}
	sort.Strings(out)
	return out
}

// countOf returns a map with every key in canonical present (zero when unused)
// and every observed key normalized. Empty keys are dropped.
func countOf(canonical []string, observed map[string]int) map[string]int {
	out := make(map[string]int, len(canonical)+len(observed))
	for _, k := range canonical {
		out[k] = 0
	}
	for k, n := range observed {
		if k = normalize(k); k != "" {
			out[k] += n
		}
	}
	return out
}

func normalize(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
