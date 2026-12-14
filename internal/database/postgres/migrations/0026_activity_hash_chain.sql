ALTER TABLE harness.activity_events
    ADD COLUMN IF NOT EXISTS prev_hash TEXT,
    ADD COLUMN IF NOT EXISTS hash      TEXT;
CREATE INDEX IF NOT EXISTS activity_events_unsealed_idx
    ON harness.activity_events (id)
    WHERE hash IS NULL;
