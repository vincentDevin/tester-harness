package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// AgentActivity is one client's share of an engagement. KeyID is the client
// key; "" gathers what no client key can be named for: the shared admin
// token, local stdio, and anything recorded before sessions carried keys.
type AgentActivity struct {
	KeyID         string     `json:"api_key_id"`
	KeyName       string     `json:"api_key_name,omitempty"`
	AgentModel    string     `json:"agent_model,omitempty"`
	PromptVersion string     `json:"prompt_version,omitempty"`
	Sessions      int        `json:"sessions"`
	ToolCalls     int        `json:"tool_calls"`
	Refusals      int        `json:"refusals"`
	Findings      int        `json:"findings"`
	Attempts      int        `json:"attempts"`
	FirstSeen     *time.Time `json:"first_seen,omitempty"`
	LastSeen      *time.Time `json:"last_seen,omitempty"`
}

// Agents breaks an engagement's actions down by the client key behind them,
// the busiest first, with the unattributable share last.
func (e *Engagements) Agents(ctx context.Context, engagementID int64) ([]AgentActivity, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	return collect(ctx, e.pool, fmt.Sprintf("engagement %d agents", engagementID), func(r pgx.Row) (a AgentActivity, err error) {
		err = r.Scan(&a.KeyID, &a.KeyName, &a.AgentModel, &a.PromptVersion, &a.Sessions, &a.ToolCalls,
			&a.Refusals, &a.Findings, &a.Attempts, &a.FirstSeen, &a.LastSeen)
		return a, err
	}, `
		WITH calls AS (
			SELECT COALESCE(api_key_id, '') AS k, count(*) AS n, count(DISTINCT conn_id) AS sessions,
			       min(start_time) AS first_seen, max(start_time) AS last_seen
			FROM harness.tool_executions WHERE engagement_id = $1 GROUP BY 1),
		refusals AS (
			SELECT COALESCE(s.api_key_id, '') AS k, count(*) AS n
			FROM harness.activity_events a LEFT JOIN harness.mcp_sessions s ON s.id = a.conn_id
			WHERE a.engagement_id = $1 AND a.event_type IN ('scope_violation', 'tool_acl_violation') GROUP BY 1),
		finds AS (
			SELECT COALESCE(recorded_by_key, '') AS k, count(*) AS n
			FROM harness.vulnerabilities WHERE engagement_id = $1 GROUP BY 1),
		atts AS (
			SELECT COALESCE(agent_id, '') AS k, count(*) AS n
			FROM harness.exploit_attempts WHERE engagement_id = $1 GROUP BY 1),
		keys AS (SELECT k FROM calls UNION SELECT k FROM refusals UNION SELECT k FROM finds UNION SELECT k FROM atts)
		SELECT keys.k, COALESCE(ak.name, ''), COALESCE(ak.agent_model, ''), COALESCE(ak.prompt_version, ''),
		       COALESCE(calls.sessions, 0), COALESCE(calls.n, 0), COALESCE(refusals.n, 0), COALESCE(finds.n, 0),
		       COALESCE(atts.n, 0), calls.first_seen, calls.last_seen
		FROM keys
		LEFT JOIN calls USING (k) LEFT JOIN refusals USING (k) LEFT JOIN finds USING (k) LEFT JOIN atts USING (k)
		LEFT JOIN harness.api_keys ak ON ak.id = keys.k
		ORDER BY keys.k = '', COALESCE(calls.n, 0) DESC, keys.k`, engagementID)
}
