-- When each chain checkpoint was handed to every alert target that keeps a
-- copy outside the harness; NULL until then.
ALTER TABLE harness.chain_checkpoints ADD COLUMN IF NOT EXISTS delivered_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS chain_checkpoints_undelivered_idx
    ON harness.chain_checkpoints (id) WHERE delivered_at IS NULL;
