CREATE TABLE IF NOT EXISTS harness.payload_artifacts (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    target_asset  TEXT        NOT NULL,
    payload       TEXT        NOT NULL,
    format        TEXT        NOT NULL,
    options       JSONB       NOT NULL DEFAULT '{}'::jsonb,
    authorization_id    BIGINT REFERENCES harness.authorizations(id) ON DELETE RESTRICT,
    approval_request_id BIGINT REFERENCES harness.approval_requests(id) ON DELETE SET NULL,
    plan_attempt_id     BIGINT REFERENCES harness.exploit_attempts(id) ON DELETE SET NULL,
    policy_decision TEXT      NOT NULL DEFAULT '',
    artifact_sha256 TEXT,
    artifact_bytes  BIGINT,
    deconfliction JSONB       NOT NULL DEFAULT '{}'::jsonb,
    status        TEXT        NOT NULL,
    operator      TEXT        NOT NULL DEFAULT '',
    notes         TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'payload_artifacts_status_check') THEN
        ALTER TABLE harness.payload_artifacts
            ADD CONSTRAINT payload_artifacts_status_check
            CHECK (status IN ('planned', 'generated', 'refused'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'payload_artifacts_generated_is_authorized') THEN
        ALTER TABLE harness.payload_artifacts
            ADD CONSTRAINT payload_artifacts_generated_is_authorized
            CHECK (
                status <> 'generated'
                OR (authorization_id IS NOT NULL AND approval_request_id IS NOT NULL)
            );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'payload_artifacts_bytes_addressed') THEN
        ALTER TABLE harness.payload_artifacts
            ADD CONSTRAINT payload_artifacts_bytes_addressed
            CHECK (
                (status = 'generated' AND artifact_sha256 IS NOT NULL AND artifact_bytes IS NOT NULL)
                OR (status <> 'generated' AND artifact_sha256 IS NULL AND artifact_bytes IS NULL)
            );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'payload_artifacts_generated_was_planned') THEN
        ALTER TABLE harness.payload_artifacts
            ADD CONSTRAINT payload_artifacts_generated_was_planned
            CHECK (status <> 'generated' OR plan_attempt_id IS NOT NULL);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'payload_artifacts_identifiers_present') THEN
        ALTER TABLE harness.payload_artifacts
            ADD CONSTRAINT payload_artifacts_identifiers_present
            CHECK (length(btrim(payload)) > 0 AND length(btrim(format)) > 0
                   AND length(btrim(target_asset)) > 0);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS payload_artifacts_engagement_idx
    ON harness.payload_artifacts (engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS payload_artifacts_sha256_idx
    ON harness.payload_artifacts (artifact_sha256)
    WHERE artifact_sha256 IS NOT NULL;
