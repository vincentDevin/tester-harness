-- Captured secrets are typed evidence: only AES-256-GCM ciphertext and a
-- nonce are stored, never the value. A captured secret is active until
-- engagement close-out destroys (zeroises) the ciphertext and records it on
-- the hash-chained activity log.
CREATE TABLE IF NOT EXISTS harness.captured_secrets (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('password','token','api_key','private_key','session_cookie','connection_string','other')),
    label         TEXT NOT NULL CHECK (length(btrim(label)) > 0),
    source        TEXT NOT NULL DEFAULT '',
    key_id        TEXT NOT NULL DEFAULT '',
    nonce         BYTEA,
    ciphertext    BYTEA,
    status        TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','destroyed')),
    note          TEXT NOT NULL DEFAULT '',
    use_count     BIGINT NOT NULL DEFAULT 0,
    last_used_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    destroyed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS captured_secrets_engagement_idx
    ON harness.captured_secrets (engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS captured_secrets_active_idx
    ON harness.captured_secrets (engagement_id) WHERE status = 'active';
