-- Signed checkpoints of the activity chain. Each names the newest sealed row
-- and its hash, links to the checkpoint before it, and is signed by the
-- instance key, so removing or rewriting rows it covers shows on verification.
-- row_id is deliberately not a foreign key: a missing row is what it detects.
CREATE TABLE IF NOT EXISTS harness.chain_checkpoints (
    id          BIGSERIAL PRIMARY KEY,
    row_id      BIGINT NOT NULL,
    head_hash   TEXT NOT NULL,
    sealed_rows BIGINT NOT NULL,
    key_id      TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL,
    envelope    JSONB NOT NULL
);
