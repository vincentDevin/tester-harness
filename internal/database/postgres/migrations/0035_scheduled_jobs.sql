CREATE TABLE IF NOT EXISTS harness.scheduled_jobs (
    id            BIGSERIAL   PRIMARY KEY,
    name          TEXT        NOT NULL,
    engagement_id BIGINT      REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind          TEXT        NOT NULL,
    spec          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    cron          TEXT        NOT NULL,
    enabled       BOOLEAN     NOT NULL DEFAULT TRUE,
    last_run_at   TIMESTAMPTZ,
    next_run_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'scheduled_jobs_kind_check') THEN
        ALTER TABLE harness.scheduled_jobs
            ADD CONSTRAINT scheduled_jobs_kind_check
            CHECK (kind IN ('playbook', 'discovery', 'trigger'));
    END IF;
END $$;
CREATE TABLE IF NOT EXISTS harness.job_runs (
    id            BIGSERIAL   PRIMARY KEY,
    job_id        BIGINT      NOT NULL REFERENCES harness.scheduled_jobs(id) ON DELETE CASCADE,
    engagement_id BIGINT,
    started_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at   TIMESTAMPTZ,
    status        TEXT        NOT NULL DEFAULT 'running',
    summary       TEXT        NOT NULL DEFAULT '',
    output        JSONB       NOT NULL DEFAULT '{}'::jsonb
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'job_runs_status_check') THEN
        ALTER TABLE harness.job_runs
            ADD CONSTRAINT job_runs_status_check
            CHECK (status IN ('running', 'ok', 'error', 'partial'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS job_runs_job_idx
    ON harness.job_runs (job_id, started_at DESC);
CREATE INDEX IF NOT EXISTS scheduled_jobs_enabled_idx
    ON harness.scheduled_jobs (enabled)
    WHERE enabled = TRUE;
