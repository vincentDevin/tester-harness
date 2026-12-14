-- Rules of Engagement, versioned per engagement. The open draft is edited by
-- the agent or the operator; signing freezes it under a content hash and
-- supersedes the version in force. engagements.current_roe_id points to the
-- signed version in force. Engagement status gains 'planned': created, not yet
-- active until an RoE is signed.
CREATE TABLE IF NOT EXISTS harness.roe_documents (
    id            BIGSERIAL   PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    version       INTEGER     NOT NULL,
    status        TEXT        NOT NULL DEFAULT 'draft',   -- draft | signed | superseded
    document      JSONB       NOT NULL DEFAULT '{}'::jsonb,
    narrative     TEXT        NOT NULL DEFAULT '',
    content_hash  TEXT        NOT NULL DEFAULT '',
    drafted_by    TEXT        NOT NULL DEFAULT '',
    signed_by     TEXT        NOT NULL DEFAULT '',
    attestation   TEXT        NOT NULL DEFAULT '',
    signed_at     TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, version)
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'roe_documents_status_check') THEN
        ALTER TABLE harness.roe_documents
            ADD CONSTRAINT roe_documents_status_check
            CHECK (status IN ('draft', 'signed', 'superseded'));
    END IF;
    -- Only a draft is unsigned, and every signed version carries its hash.
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'roe_documents_signed_check') THEN
        ALTER TABLE harness.roe_documents
            ADD CONSTRAINT roe_documents_signed_check
            CHECK ((status = 'draft') = (signed_at IS NULL)
               AND (status = 'draft' OR (content_hash <> '' AND signed_by <> '')));
    END IF;
END $$;
-- At most one open draft and one version in force per engagement.
CREATE UNIQUE INDEX IF NOT EXISTS roe_documents_one_draft
    ON harness.roe_documents (engagement_id) WHERE status = 'draft';
CREATE UNIQUE INDEX IF NOT EXISTS roe_documents_one_signed
    ON harness.roe_documents (engagement_id) WHERE status = 'signed';

ALTER TABLE harness.engagements
    ADD COLUMN IF NOT EXISTS current_roe_id BIGINT REFERENCES harness.roe_documents(id) ON DELETE SET NULL;
