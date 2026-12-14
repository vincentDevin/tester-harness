-- The engagement outcome ledger is written at close; a recompute rewrites it
-- from current facts and records that it happened, so a late change (a retest
-- result, a re-triaged finding) is reflected explicitly, never silently. The
-- counter and timestamp are only ever advanced by the recompute path.
ALTER TABLE harness.engagement_outcomes
    ADD COLUMN IF NOT EXISTS recompute_count INT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS recomputed_at TIMESTAMPTZ;
