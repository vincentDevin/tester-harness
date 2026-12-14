package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	"github.com/jackc/pgx/v5"
)

// TargetRefs resolves a reference (an engagement, scheduled job, objective,
// finding, exploit attempt, persistence test, technique observation, or an
// engagement target name) to the target ids of
// the engagement(s) it belongs to. The MCP session target pin uses it.
type TargetRefs struct {
	pool *Pool
}

func NewTargetRefs(pool *Pool) *TargetRefs {
	if pool == nil {
		return nil
	}
	return &TargetRefs{pool: pool}
}

// Reference kinds, matching the mcp package's Ref* constants. Jobs and findings
// with no engagement resolve to "" so a pinned session treats them as foreign;
// objectives with no engagement are shared and resolve to nothing.
var targetRefQueries = map[string]string{
	"engagement": `SELECT target_id::text FROM harness.engagements WHERE id = $1`,
	"job": `SELECT COALESCE(e.target_id::text, '') FROM harness.scheduled_jobs j
		LEFT JOIN harness.engagements e ON e.id = j.engagement_id WHERE j.id = $1`,
	"objective": `SELECT e.target_id::text FROM harness.objectives o
		JOIN harness.engagements e ON e.id = o.engagement_id WHERE o.id = $1`,
	"finding": `SELECT COALESCE(e.target_id::text, '') FROM harness.vulnerabilities v
		LEFT JOIN harness.engagements e ON e.id = v.engagement_id WHERE v.id = $1`,
	"attempt": `SELECT e.target_id::text FROM harness.exploit_attempts a
		JOIN harness.engagements e ON e.id = a.engagement_id WHERE a.id = $1`,
	"persistence_test": `SELECT e.target_id::text FROM harness.persistence_tests p
		JOIN harness.engagements e ON e.id = p.engagement_id WHERE p.id = $1`,
	"observation": `SELECT e.target_id::text FROM harness.technique_observations o
		JOIN harness.engagements e ON e.id = o.engagement_id WHERE o.id = $1`,
	"target": `SELECT DISTINCT target_id::text FROM harness.engagements WHERE target = $1`,
}

// TargetIDs returns the target ids ref belongs to; none if it does not exist.
func (r *TargetRefs) TargetIDs(ctx context.Context, kind, ref string) ([]string, error) {
	if r == nil {
		return nil, errors.New("target refs: postgres not configured")
	}
	q, ok := targetRefQueries[kind]
	if !ok {
		return nil, fmt.Errorf("unknown reference kind %q", kind)
	}
	var arg any = ref
	if kind != "target" {
		id, err := strconv.ParseInt(ref, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%s id %q is not an integer", kind, ref)
		}
		arg = id
	}
	return collect(ctx, r.pool, fmt.Sprintf("resolve %s %s", kind, ref), func(row pgx.Row) (id string, err error) {
		err = row.Scan(&id)
		return id, err
	}, q, arg)
}
