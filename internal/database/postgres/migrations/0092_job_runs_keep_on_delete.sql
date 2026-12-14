-- A deleted scheduled job keeps its run history: the runs stay, with job_id
-- cleared, instead of cascading away with the job.
ALTER TABLE harness.job_runs ALTER COLUMN job_id DROP NOT NULL;
ALTER TABLE harness.job_runs DROP CONSTRAINT job_runs_job_id_fkey;
ALTER TABLE harness.job_runs
    ADD CONSTRAINT job_runs_job_id_fkey
    FOREIGN KEY (job_id) REFERENCES harness.scheduled_jobs(id) ON DELETE SET NULL;
