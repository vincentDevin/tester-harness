-- Lessons: candidates derived deterministically from recorded outcomes, and
-- the owner-gated adoption of one into a methodology version. Only a held-out
-- benchmark comparison plus one operator signature (kind 'adoption', by an
-- identity distinct from the proposer) moves a lesson to adopted; a rollback
-- moves the active pointer back and keeps the history.
CREATE TABLE IF NOT EXISTS harness.lessons (
    id                BIGSERIAL PRIMARY KEY,
    fingerprint       TEXT   NOT NULL UNIQUE,
    surface           TEXT   NOT NULL,
    cue               TEXT   NOT NULL DEFAULT '',
    proposed_change   JSONB  NOT NULL,
    evidence          JSONB  NOT NULL DEFAULT '{}'::jsonb,
    status            TEXT   NOT NULL DEFAULT 'candidate',
    benchmark_run_id  BIGINT REFERENCES harness.benchmark_runs(id) ON DELETE SET NULL,
    baseline_run_id   BIGINT REFERENCES harness.benchmark_runs(id) ON DELETE SET NULL,
    baseline_version  INTEGER NOT NULL DEFAULT 0,
    adopted_version   INTEGER,
    proposed_by       TEXT   NOT NULL DEFAULT '',
    proposed_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at        TIMESTAMPTZ,
    decided_by        TEXT   NOT NULL DEFAULT '',
    signoff_id        BIGINT REFERENCES harness.signoffs(id) ON DELETE SET NULL,
    rationale         TEXT   NOT NULL DEFAULT '',
    CONSTRAINT lessons_status_valid CHECK (status IN ('candidate','proposed','adopted','rejected','rolled_back')),
    CONSTRAINT lessons_surface_tunable CHECK (surface IN
        ('discovery_profiles','tool_heuristics','catalogue_profile','retest_templates','detection_templates'))
);
CREATE INDEX IF NOT EXISTS lessons_status_idx ON harness.lessons (status, proposed_at DESC, id DESC);
