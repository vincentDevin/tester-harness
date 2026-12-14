CREATE TABLE IF NOT EXISTS harness.authorizations (
    id            BIGSERIAL PRIMARY KEY,
    title         TEXT        NOT NULL,
    client_name   TEXT        NOT NULL,
    document      BYTEA       NOT NULL,
    document_sha256 TEXT      NOT NULL,
    content_type  TEXT        NOT NULL DEFAULT 'application/octet-stream',
    filename      TEXT        NOT NULL DEFAULT '',
    size_bytes    BIGINT      NOT NULL,
    valid_from    TIMESTAMPTZ,
    valid_until   TIMESTAMPTZ,
    scope_summary TEXT        NOT NULL DEFAULT '',
    attested_by   TEXT,
    attested_at   TIMESTAMPTZ,
    attestation   TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS authorizations_sha256_key
    ON harness.authorizations (document_sha256);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'authorizations_attestation_complete'
    ) THEN
        ALTER TABLE harness.authorizations
            ADD CONSTRAINT authorizations_attestation_complete
            CHECK (
                (attested_by IS NULL AND attested_at IS NULL) OR
                (attested_by IS NOT NULL AND btrim(attested_by) <> '' AND attested_at IS NOT NULL)
            );
    END IF;
END $$;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'authorizations_validity_ordered'
    ) THEN
        ALTER TABLE harness.authorizations
            ADD CONSTRAINT authorizations_validity_ordered
            CHECK (valid_from IS NULL OR valid_until IS NULL OR valid_from < valid_until);
    END IF;
END $$;
ALTER TABLE harness.engagements
    ADD COLUMN IF NOT EXISTS authorization_id BIGINT
    REFERENCES harness.authorizations(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS engagements_authorization_idx
    ON harness.engagements (authorization_id)
    WHERE authorization_id IS NOT NULL;
