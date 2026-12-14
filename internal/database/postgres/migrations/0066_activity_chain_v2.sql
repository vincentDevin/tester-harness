-- Chain format 2: a sealed row records its leaf (the hash of its fields), and
-- hash links that leaf to the previous row, so a row known only by its leaf
-- can still be verified. chain_version says which format sealed a row; a
-- sealed row without one was sealed by format 1, and keeps it.
ALTER TABLE harness.activity_events ADD COLUMN IF NOT EXISTS leaf_hash TEXT;
ALTER TABLE harness.activity_events ADD COLUMN IF NOT EXISTS chain_version SMALLINT;
ALTER TABLE harness.activity_events DROP CONSTRAINT IF EXISTS activity_events_chain_version_check;
ALTER TABLE harness.activity_events ADD CONSTRAINT activity_events_chain_version_check
    CHECK (chain_version IN (1, 2) AND (chain_version = 1 OR leaf_hash IS NOT NULL));
