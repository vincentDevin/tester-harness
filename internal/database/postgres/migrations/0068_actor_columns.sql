-- Who did each action: the session and the client key behind it (NULL for
-- the shared admin token or local stdio), so agents acting together in one
-- engagement are told apart in every table that records an action.
ALTER TABLE harness.tool_executions ADD COLUMN IF NOT EXISTS conn_id TEXT;
ALTER TABLE harness.tool_executions ADD COLUMN IF NOT EXISTS api_key_id TEXT
    REFERENCES harness.api_keys(id) ON DELETE SET NULL;
ALTER TABLE harness.tool_executions ADD COLUMN IF NOT EXISTS engagement_id BIGINT
    REFERENCES harness.engagements(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS tool_executions_engagement_idx ON harness.tool_executions (engagement_id) WHERE engagement_id IS NOT NULL;

ALTER TABLE harness.vulnerabilities ADD COLUMN IF NOT EXISTS recorded_by_conn TEXT;
ALTER TABLE harness.vulnerabilities ADD COLUMN IF NOT EXISTS recorded_by_key TEXT
    REFERENCES harness.api_keys(id) ON DELETE SET NULL;

ALTER TABLE harness.approval_requests ADD COLUMN IF NOT EXISTS api_key_id TEXT
    REFERENCES harness.api_keys(id) ON DELETE SET NULL;
ALTER TABLE harness.operator_checkpoints ADD COLUMN IF NOT EXISTS api_key_id TEXT
    REFERENCES harness.api_keys(id) ON DELETE SET NULL;
