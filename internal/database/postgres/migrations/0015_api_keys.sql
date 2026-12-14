CREATE TABLE IF NOT EXISTS harness.api_keys (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    key_prefix   TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    role         TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS api_keys_hash_idx ON harness.api_keys (key_hash);
CREATE INDEX IF NOT EXISTS api_keys_active_idx
    ON harness.api_keys (created_at DESC) WHERE revoked_at IS NULL;
