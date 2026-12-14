-- The MCP execution a tool run came from, so its stored output can be paged
-- by execution id.
ALTER TABLE harness.tool_runs
    ADD COLUMN IF NOT EXISTS execution_id TEXT;
CREATE UNIQUE INDEX IF NOT EXISTS tool_runs_execution_id_key
    ON harness.tool_runs (execution_id) WHERE execution_id IS NOT NULL;
