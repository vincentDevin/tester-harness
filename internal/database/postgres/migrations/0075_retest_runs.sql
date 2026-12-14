-- A retest run re-runs the confirming checks of a finished engagement's
-- findings, inside a retest engagement of its own, and records one result per
-- finding. A run still running when the harness starts again was cut short:
-- it becomes interrupted.
CREATE TABLE IF NOT EXISTS harness.retest_runs (
    id                     BIGSERIAL   PRIMARY KEY,
    baseline_engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    retest_engagement_id   BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    status                 TEXT        NOT NULL DEFAULT 'pending'
                           CHECK (status IN ('pending', 'running', 'finished', 'interrupted')),
    requested_by           TEXT        NOT NULL DEFAULT '',
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at             TIMESTAMPTZ,
    finished_at            TIMESTAMPTZ,
    CHECK (baseline_engagement_id <> retest_engagement_id)
);
CREATE INDEX IF NOT EXISTS retest_runs_baseline_idx ON harness.retest_runs (baseline_engagement_id, created_at);

-- What re-running a finding's check showed. fixed means the target answered
-- and the predicate no longer held; anything that could not show that is
-- inconclusive, refused or not_retestable, never fixed.
CREATE TABLE IF NOT EXISTS harness.retest_results (
    retest_run_id BIGINT      NOT NULL REFERENCES harness.retest_runs(id) ON DELETE CASCADE,
    finding_id    BIGINT      NOT NULL REFERENCES harness.vulnerabilities(id) ON DELETE CASCADE,
    outcome       TEXT        NOT NULL
                  CHECK (outcome IN ('still_vulnerable', 'fixed', 'regressed', 'inconclusive', 'refused', 'not_retestable')),
    answered      BOOLEAN     NOT NULL DEFAULT false,
    detail        TEXT        NOT NULL DEFAULT '',
    proof         JSONB,
    execution_ids TEXT[]      NOT NULL DEFAULT '{}',
    checked_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (retest_run_id, finding_id),
    CHECK (outcome <> 'fixed' OR answered)
);
