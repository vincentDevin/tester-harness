-- A retest engagement names the engagement it re-verifies. Its run keeps the
-- findings it re-checks and the names of the secrets it must be given to
-- start; the values are never stored. A retest engagement has one run.
ALTER TABLE harness.engagements
    ADD COLUMN IF NOT EXISTS baseline_engagement_id BIGINT REFERENCES harness.engagements(id) ON DELETE SET NULL;

ALTER TABLE harness.retest_runs
    ADD COLUMN IF NOT EXISTS finding_ids   BIGINT[] NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS needs_secrets TEXT[]   NOT NULL DEFAULT '{}';

CREATE UNIQUE INDEX IF NOT EXISTS retest_runs_one_per_engagement ON harness.retest_runs (retest_engagement_id);
