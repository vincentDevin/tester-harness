-- The client key that opened each MCP session (NULL for the shared admin
-- token or a local stdio session), and what the operator declares drives each
-- key: the model and the prompt version. The server cannot observe either, so
-- the operator's declaration is the accountable source.
ALTER TABLE harness.mcp_sessions ADD COLUMN IF NOT EXISTS api_key_id TEXT
    REFERENCES harness.api_keys(id) ON DELETE SET NULL;
ALTER TABLE harness.api_keys ADD COLUMN IF NOT EXISTS agent_model TEXT;
ALTER TABLE harness.api_keys ADD COLUMN IF NOT EXISTS prompt_version TEXT;
