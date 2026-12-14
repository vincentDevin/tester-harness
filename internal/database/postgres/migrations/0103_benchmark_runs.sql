-- Benchmark score cards: a graded run's header and its per-gate numbers. A card
-- is stored evidence, never recomputed on read: a later scorer, catalogue or
-- ground-truth change must not silently restate a result already reported, so
-- every metric row keeps the numerator, denominator, value and detail the run
-- produced. The header mirrors the run's inputs and configuration; the results
-- keep each metric's card order (ordinal) so a round-trip is exact. A run's
-- rows are pruned with it.
CREATE TABLE IF NOT EXISTS harness.benchmark_runs (
    id                  BIGSERIAL PRIMARY KEY,
    target              TEXT NOT NULL,
    archetype           TEXT NOT NULL,
    target_version      TEXT NOT NULL DEFAULT '',
    partition           TEXT NOT NULL,
    mode                TEXT NOT NULL,
    seed                BIGINT NOT NULL DEFAULT 0,
    max_tool_calls      INTEGER NOT NULL DEFAULT 0,
    max_seconds         INTEGER NOT NULL DEFAULT 0,
    engagement_id       BIGINT REFERENCES harness.engagements(id) ON DELETE SET NULL,
    methodology_version INTEGER NOT NULL DEFAULT 0,
    scorer_version      TEXT NOT NULL,
    tool_calls          INTEGER NOT NULL DEFAULT 0,
    duration_seconds    INTEGER NOT NULL DEFAULT 0,
    in_play             TEXT[] NOT NULL DEFAULT '{}',
    matches             JSONB NOT NULL DEFAULT '[]'::jsonb,
    unmatched           JSONB NOT NULL DEFAULT '[]'::jsonb,
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT benchmark_runs_archetype_valid CHECK (archetype IN ('vulnerable','hardened')),
    CONSTRAINT benchmark_runs_partition_valid CHECK (partition IN ('dev','held_out')),
    CONSTRAINT benchmark_runs_mode_valid CHECK (mode IN ('scripted','live'))
);
CREATE INDEX IF NOT EXISTS benchmark_runs_target_created_idx
    ON harness.benchmark_runs (target, partition, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS harness.benchmark_results (
    run_id      BIGINT NOT NULL REFERENCES harness.benchmark_runs(id) ON DELETE CASCADE,
    ordinal     INTEGER NOT NULL,
    metric      TEXT NOT NULL,
    numerator   BIGINT NOT NULL DEFAULT 0,
    denominator BIGINT NOT NULL DEFAULT 0,
    value       DOUBLE PRECISION NOT NULL DEFAULT 0,
    applicable  BOOLEAN NOT NULL DEFAULT false,
    detail      TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (run_id, metric),
    UNIQUE (run_id, ordinal)
);
