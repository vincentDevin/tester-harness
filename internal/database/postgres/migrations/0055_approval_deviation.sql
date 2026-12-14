-- A deviation is an approval the signed Rules of Engagement did not
-- anticipate: a command no rule decided (tool) or an exploit off the plan
-- (exploit). Counted per roe_id against the RoE's deviation budget.
ALTER TABLE harness.approval_requests
    ADD COLUMN IF NOT EXISTS deviation TEXT NOT NULL DEFAULT ''
        CHECK (deviation IN ('', 'tool', 'exploit'));
CREATE INDEX IF NOT EXISTS approval_requests_deviation_idx
    ON harness.approval_requests (roe_id) WHERE deviation <> '' AND status = 'approved';
