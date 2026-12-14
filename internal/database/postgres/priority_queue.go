package postgres

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"tester-harness/internal/findings"
	"tester-harness/internal/priority"
)

// queueLimit bounds the findings an engagement's priority queue reads.
const queueLimit = 500

// PriorityQueue is an engagement's findings by their stored priority, worst
// first: what to remediate first. Findings fixed or set aside are counted,
// not ranked; findings with no decision yet are listed apart.
type PriorityQueue struct {
	EngagementID  int64           `json:"engagement_id"`
	Counts        map[string]int  `json:"counts"`
	Findings      []QueuedFinding `json:"findings"`
	Unprioritized []QueuedFinding `json:"unprioritized"`
	Closed        int             `json:"closed"`
}

// QueuedFinding is a finding in the queue with its triage state and, once
// decided, its stored decision: the outcome, the inputs it was read from, the
// rule that matched and a one-line rationale, which says when the finding was
// read down from its severity and why.
type QueuedFinding struct {
	FindingID     int64            `json:"finding_id"`
	Title         string           `json:"title"`
	Severity      string           `json:"severity"`
	Outcome       priority.Outcome `json:"outcome,omitempty"`
	Inputs        priority.Inputs  `json:"input_tuple,omitzero"`
	MatchedRule   string           `json:"matched_rule,omitempty"`
	PolicyVersion string           `json:"policy_version,omitempty"`
	ComputedAt    time.Time        `json:"computed_at,omitzero"`
	Rationale     string           `json:"rationale,omitempty"`
	Status        string           `json:"status"`
	FixVerified   bool             `json:"fix_verified"`
	Owner         string           `json:"owner,omitempty"`
	DueDate       string           `json:"due_date,omitempty"`
}

// Queue reads an engagement's priority queue: Act, then Attend, then Track,
// and by severity within each. It decides nothing: a finding is ranked by the
// decision stored for it.
func (p *FindingPriority) Queue(ctx context.Context, engagementID int64) (PriorityQueue, error) {
	if p == nil {
		return PriorityQueue{}, errors.New("priority store: postgres not configured")
	}
	found, _, err := NewEngagements(p.pool).SearchFindings(ctx, FindingFilter{EngagementID: &engagementID, Limit: queueLimit})
	if err != nil {
		return PriorityQueue{}, fmt.Errorf("list the engagement's findings: %w", err)
	}
	q := PriorityQueue{EngagementID: engagementID, Counts: map[string]int{"act": 0, "attend": 0, "track": 0},
		Findings: []QueuedFinding{}, Unprioritized: []QueuedFinding{}}
	for _, f := range found {
		if findings.Closed(f.Status) {
			q.Closed++
			continue
		}
		qf := QueuedFinding{FindingID: f.ID, Title: f.Title, Severity: f.Severity, Status: f.Status,
			FixVerified: f.FixVerifiedAt != nil, Owner: f.Owner}
		if f.DueDate != nil {
			qf.DueDate = f.DueDate.Format(time.DateOnly)
		}
		rec, err := p.LatestFor(ctx, f.ID)
		if errors.Is(err, ErrNotFound) {
			q.Unprioritized = append(q.Unprioritized, qf)
			continue
		}
		if err != nil {
			return PriorityQueue{}, fmt.Errorf("read finding %d's priority: %w", f.ID, err)
		}
		qf.Outcome, qf.Inputs, qf.MatchedRule, qf.PolicyVersion = rec.Outcome, rec.Inputs, rec.MatchedRule, rec.PolicyVersion
		qf.ComputedAt, qf.Rationale = rec.ComputedAt, rec.Decision().Explain()
		q.Findings = append(q.Findings, qf)
		q.Counts[string(rec.Outcome)]++
	}
	sort.SliceStable(q.Findings, func(i, j int) bool {
		a, b := q.Findings[i], q.Findings[j]
		if a.Outcome.Rank() != b.Outcome.Rank() {
			return a.Outcome.Rank() > b.Outcome.Rank()
		}
		if sa, sb := findings.SeverityRank(a.Severity), findings.SeverityRank(b.Severity); sa != sb {
			return sa > sb
		}
		return a.FindingID < b.FindingID
	})
	return q, nil
}
