package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// FindingDiff compares two engagements' findings by fingerprint. A baseline
// finding not recorded again is not re-observed: nothing re-ran its check, so
// it is not shown fixed.
type FindingDiff struct {
	BaselineID    int64                  `json:"baseline_engagement_id"`
	CurrentID     int64                  `json:"current_engagement_id"`
	NotReobserved []DiffFinding          `json:"not_reobserved"`
	New           []DiffFinding          `json:"new"`
	Persisted     []DiffFinding          `json:"persisted"`
	Counts        map[string]DiffCounter `json:"severity_counts"`
}

type DiffFinding struct {
	ID          int64  `json:"id"`
	Fingerprint string `json:"fingerprint"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	CWE         string `json:"cwe,omitempty"`
}

type DiffCounter struct {
	NotReobserved int `json:"not_reobserved"`
	New           int `json:"new"`
	Persisted     int `json:"persisted"`
}

// DiffEngagements compares two engagements' findings by fingerprint.
// Findings set aside as false positives or accepted risks take no part.
func (e *Engagements) DiffEngagements(ctx context.Context, baselineID, currentID int64) (FindingDiff, error) {
	if e == nil {
		return FindingDiff{}, errors.New("engagements store: postgres not configured")
	}
	if baselineID == currentID {
		return FindingDiff{}, errors.New("baseline and current must be different engagements")
	}

	const q = `
		WITH base AS (
			SELECT id, fingerprint, title, severity, COALESCE(cwe, '') AS cwe
			FROM harness.vulnerabilities
			WHERE engagement_id = $1 AND status NOT IN ('false_positive', 'accepted_risk')
		),
		curr AS (
			SELECT id, fingerprint, title, severity, COALESCE(cwe, '') AS cwe
			FROM harness.vulnerabilities
			WHERE engagement_id = $2 AND status NOT IN ('false_positive', 'accepted_risk')
		),
		not_reobserved AS (
			SELECT base.id, base.fingerprint, base.title, base.severity, base.cwe, 'not_reobserved' AS bucket
			FROM base
			LEFT JOIN curr ON base.fingerprint = curr.fingerprint
			WHERE curr.fingerprint IS NULL
		),
		new_only AS (
			SELECT curr.id, curr.fingerprint, curr.title, curr.severity, curr.cwe, 'new' AS bucket
			FROM curr
			LEFT JOIN base ON curr.fingerprint = base.fingerprint
			WHERE base.fingerprint IS NULL
		),
		persisted AS (
			SELECT curr.id, curr.fingerprint, curr.title, curr.severity, curr.cwe, 'persisted' AS bucket
			FROM curr
			INNER JOIN base ON curr.fingerprint = base.fingerprint
		)
		SELECT * FROM not_reobserved
		UNION ALL SELECT * FROM new_only
		UNION ALL SELECT * FROM persisted
		ORDER BY bucket, severity, fingerprint
	`

	rows, err := e.pool.Query(ctx, q, baselineID, currentID)
	if err != nil {
		return FindingDiff{}, fmt.Errorf("diff query: %w", err)
	}
	defer rows.Close()

	out := FindingDiff{
		BaselineID: baselineID,
		CurrentID:  currentID,
		Counts:     make(map[string]DiffCounter),
	}

	for rows.Next() {
		var f DiffFinding
		var bucket string
		if err := rows.Scan(&f.ID, &f.Fingerprint, &f.Title, &f.Severity, &f.CWE, &bucket); err != nil {
			return FindingDiff{}, fmt.Errorf("scan diff row: %w", err)
		}
		c := out.Counts[f.Severity]
		switch bucket {
		case "not_reobserved":
			out.NotReobserved = append(out.NotReobserved, f)
			c.NotReobserved++
		case "new":
			out.New = append(out.New, f)
			c.New++
		case "persisted":
			out.Persisted = append(out.Persisted, f)
			c.Persisted++
		}
		out.Counts[f.Severity] = c
	}
	return out, rows.Err()
}

type KillChainNode struct {
	FindingID int64  `json:"finding_id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Depth     int    `json:"depth"`
	Path      string `json:"path"`
	Relation  string `json:"relation"`
}

func (e *Engagements) TraverseKillChain(ctx context.Context, fromFindingID int64, maxDepth int) ([]KillChainNode, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	if maxDepth <= 0 {
		maxDepth = 5
	}

	const q = `
		WITH RECURSIVE chain(finding_id, title, severity, depth, path, visited, relation) AS (
			-- Root: the starting finding.
			SELECT
				v.id,
				v.title,
				v.severity,
				0 AS depth,
				v.id::text AS path,
				ARRAY[v.id] AS visited,
				''::text AS relation
			FROM harness.vulnerabilities v
			WHERE v.id = $1

			UNION ALL

			SELECT
				next_v.id,
				next_v.title,
				next_v.severity,
				c.depth + 1,
				c.path || ' --[' || edge.relation || ']--> ' || next_v.id::text,
				c.visited || next_v.id,
				edge.relation
			FROM chain c
			JOIN harness.kill_chain_edges edge ON edge.from_finding_id = c.finding_id
			JOIN harness.vulnerabilities next_v ON next_v.id = edge.to_finding_id
			WHERE c.depth < $2
			  AND NOT (next_v.id = ANY(c.visited))   -- cycle guard
		)
		SELECT finding_id, title, severity, depth, path, relation
		FROM chain
		ORDER BY depth, finding_id
	`

	return collect(ctx, e.pool, "traverse query", func(r pgx.Row) (n KillChainNode, err error) {
		err = r.Scan(&n.FindingID, &n.Title, &n.Severity, &n.Depth, &n.Path, &n.Relation)
		return n, err
	}, q, fromFindingID, maxDepth)
}
