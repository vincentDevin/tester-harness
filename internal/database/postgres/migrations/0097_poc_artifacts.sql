-- Operator-reviewed proof-of-concept artifacts an engagement may run. A PoC is
-- inert until an operator signs its exact body (a poc_approval sign-off over
-- body_sha256); running one is the gated exploit path, and editing an approved
-- PoC supersedes the row and voids its approval.
CREATE TABLE IF NOT EXISTS harness.poc_artifacts (
    id               BIGSERIAL PRIMARY KEY,
    engagement_id    BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    cve_id           TEXT        NOT NULL DEFAULT '',
    source_refs      JSONB       NOT NULL DEFAULT '[]'::jsonb,
    language         TEXT        NOT NULL,
    body             TEXT        NOT NULL,
    body_sha256      TEXT        NOT NULL,
    predicate_kind   TEXT        NOT NULL DEFAULT '',
    predicate_marker TEXT        NOT NULL DEFAULT '',
    status           TEXT        NOT NULL,
    drafted_by       TEXT        NOT NULL,
    reviewed_by      TEXT        NOT NULL DEFAULT '',
    reviewed_at      TIMESTAMPTZ,
    signoff_id       BIGINT UNIQUE REFERENCES harness.signoffs(id),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'poc_artifacts_status_check') THEN
        ALTER TABLE harness.poc_artifacts
            ADD CONSTRAINT poc_artifacts_status_check
            CHECK (status IN ('draft', 'submitted', 'approved', 'rejected', 'superseded'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'poc_artifacts_approved_is_signed') THEN
        ALTER TABLE harness.poc_artifacts
            ADD CONSTRAINT poc_artifacts_approved_is_signed
            CHECK (status <> 'approved' OR (signoff_id IS NOT NULL AND reviewed_by <> '' AND reviewed_at IS NOT NULL));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS poc_artifacts_engagement_idx
    ON harness.poc_artifacts (engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS poc_artifacts_status_idx
    ON harness.poc_artifacts (status)
    WHERE status IN ('submitted', 'approved');
CREATE INDEX IF NOT EXISTS poc_artifacts_sha256_idx
    ON harness.poc_artifacts (body_sha256);
