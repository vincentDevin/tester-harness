CREATE TABLE IF NOT EXISTS harness.mcp_sessions (
    id               TEXT PRIMARY KEY,
    session_id       TEXT,
    transport        TEXT NOT NULL,
    remote_addr      TEXT,
    client_name      TEXT,
    client_version   TEXT,
    engagement_id    BIGINT REFERENCES harness.engagements(id) ON DELETE SET NULL,
    target_id        UUID   REFERENCES harness.targets(id)     ON DELETE SET NULL,
    tool_calls       BIGINT NOT NULL DEFAULT 0,
    connected_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_activity_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    disconnected_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS mcp_sessions_live_idx
    ON harness.mcp_sessions (connected_at DESC) WHERE disconnected_at IS NULL;
CREATE INDEX IF NOT EXISTS mcp_sessions_engagement_idx
    ON harness.mcp_sessions (engagement_id);
ALTER TABLE harness.activity_events ADD COLUMN IF NOT EXISTS conn_id TEXT;
CREATE INDEX IF NOT EXISTS activity_events_conn_idx
    ON harness.activity_events (conn_id, created_at DESC);
