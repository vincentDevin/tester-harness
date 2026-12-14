-- Layer 3 of the finding-priority engine: a per-finding, append-only history of
-- priority decisions. A recompute appends a row only when a finding's outcome,
-- input tuple or matched rule changes; an unchanged re-decision writes nothing.
-- Rows are never updated or deleted, so the rationale behind an earlier decision
-- (the exact inputs and policy version it was made under) survives for audit and
-- for offline attribution replay.
CREATE TABLE IF NOT EXISTS harness.finding_priority (
    id             BIGSERIAL   PRIMARY KEY,
    finding_id     BIGINT      NOT NULL REFERENCES harness.vulnerabilities(id) ON DELETE CASCADE,
    outcome        TEXT        NOT NULL,
    input_tuple    JSONB       NOT NULL,
    matched_rule   TEXT        NOT NULL,
    policy_version TEXT        NOT NULL,
    computed_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'finding_priority_outcome_check') THEN
        ALTER TABLE harness.finding_priority
            ADD CONSTRAINT finding_priority_outcome_check
            CHECK (outcome IN ('track', 'attend', 'act'));
    END IF;
END $$;
-- The read paths are "latest for a finding" and "history for a finding", both
-- newest-first; one index serves both.
CREATE INDEX IF NOT EXISTS finding_priority_finding_computed_idx
    ON harness.finding_priority (finding_id, computed_at DESC, id DESC);
