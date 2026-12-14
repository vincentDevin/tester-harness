-- Captured credentials, sessions and capability URLs are bound to the vantage
-- (network zone / sandbox connection) where they were obtained. Only a digest
-- of the value is kept for reuse checks; plaintext is never stored here.
CREATE TABLE IF NOT EXISTS harness.vantage_artifacts (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind          TEXT   NOT NULL CHECK (kind IN ('credential', 'session', 'capability_url', 'artifact')),
    label         TEXT   NOT NULL DEFAULT '',
    digest        TEXT   NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    vantage       TEXT   NOT NULL CHECK (length(btrim(vantage)) > 0),
    source        TEXT   NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at  TIMESTAMPTZ,
    use_count     BIGINT NOT NULL DEFAULT 0,
    UNIQUE (engagement_id, kind, digest, vantage)
);
CREATE INDEX IF NOT EXISTS vantage_artifacts_engagement_idx
    ON harness.vantage_artifacts (engagement_id, vantage);
CREATE INDEX IF NOT EXISTS vantage_artifacts_digest_idx
    ON harness.vantage_artifacts (engagement_id, digest);
