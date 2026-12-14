-- Continuous blue-team validation (#134): a purpose-built job kind, plus the
-- per-run results so runs can be compared over time for detection drift.

-- Widen the scheduled-job kinds to include validation.
ALTER TABLE harness.scheduled_jobs DROP CONSTRAINT IF EXISTS scheduled_jobs_kind_check;
ALTER TABLE harness.scheduled_jobs
    ADD CONSTRAINT scheduled_jobs_kind_check
    CHECK (kind IN ('playbook', 'discovery', 'trigger', 'validation'));

-- One validation run (one firing of a validation job) and its per-(technique,
-- box) results. A result's verdict comes from adjudicating the observation
-- (#177); unknown means the source could not answer (never a regression).
CREATE TABLE IF NOT EXISTS harness.validation_runs (
    id            BIGSERIAL   PRIMARY KEY,
    job_run_id    BIGINT      NOT NULL REFERENCES harness.job_runs(id) ON DELETE CASCADE,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at   TIMESTAMPTZ,
    status        TEXT        NOT NULL,
    CONSTRAINT validation_runs_status CHECK (status IN ('running', 'ok', 'error', 'partial'))
);

CREATE INDEX IF NOT EXISTS validation_runs_job_run_idx ON harness.validation_runs (job_run_id);
CREATE INDEX IF NOT EXISTS validation_runs_engagement_idx ON harness.validation_runs (engagement_id, started_at DESC);

CREATE TABLE IF NOT EXISTS harness.validation_results (
    run_id             BIGINT NOT NULL REFERENCES harness.validation_runs(id) ON DELETE CASCADE,
    technique_id       TEXT   NOT NULL,
    box                TEXT   NOT NULL,
    attck_technique_id TEXT   NOT NULL DEFAULT '',
    verdict            TEXT   NOT NULL,
    match_basis        TEXT   NOT NULL DEFAULT '',
    rule_id            TEXT   NOT NULL DEFAULT '',
    latency_ms         BIGINT,
    observation_id     BIGINT,
    PRIMARY KEY (run_id, technique_id, box),
    CONSTRAINT validation_results_verdict CHECK (verdict IN ('detected', 'missed', 'unknown', 'error'))
);
