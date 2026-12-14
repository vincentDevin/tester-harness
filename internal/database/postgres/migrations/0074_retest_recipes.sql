-- The marker an attempt's success predicate looked for, beside its kind, so
-- the check can be run again from the row alone.
ALTER TABLE harness.exploit_attempts ADD COLUMN IF NOT EXISTS predicate_marker TEXT NOT NULL DEFAULT '';

-- A finding's stored confirming check: the steps to re-run, the predicate
-- that holds while the target is still vulnerable, and the check that the
-- target answered at all. A recipe a proven exploit produced outranks one the
-- agent supplied. No secret is stored: the recipe names the arguments whose
-- values a retest supplies.
CREATE TABLE IF NOT EXISTS harness.finding_retest_recipes (
    finding_id    BIGINT      PRIMARY KEY REFERENCES harness.vulnerabilities(id) ON DELETE CASCADE,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    recipe        JSONB       NOT NULL,
    source        TEXT        NOT NULL CHECK (source IN ('exploit', 'agent')),
    attempt_id    BIGINT      REFERENCES harness.exploit_attempts(id) ON DELETE SET NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
