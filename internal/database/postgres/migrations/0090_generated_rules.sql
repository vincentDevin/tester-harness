-- Detection rules the harness generated from an engagement's own observed
-- evidence (see internal/detgen). A candidate carries the provenance it was
-- built from and the validation counts that justify it; an operator reviews it
-- to approved before it is exported or relied on. A candidate that could not be
-- validated at generation is stored rejected, so the attempt stays visible.
-- Rule bodies contain target-derived tokens and live only in the database.
CREATE TABLE IF NOT EXISTS harness.generated_rules (
    id            BIGSERIAL   PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    source_kind   TEXT        NOT NULL,
    source_id     BIGINT      NOT NULL DEFAULT 0,
    format        TEXT        NOT NULL,
    title         TEXT        NOT NULL,
    techniques    TEXT[]      NOT NULL DEFAULT '{}',
    body          TEXT        NOT NULL,
    body_sha256   TEXT        NOT NULL,
    provenance    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    validation    JSONB       NOT NULL DEFAULT '{}'::jsonb,
    status        TEXT        NOT NULL,
    reviewed_by   TEXT        NOT NULL DEFAULT '',
    reviewed_at   TIMESTAMPTZ,
    signoff_id    BIGINT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT generated_rules_source_kind CHECK (source_kind IN ('observation', 'finding')),
    CONSTRAINT generated_rules_status      CHECK (status IN ('candidate', 'approved', 'rejected')),
    CONSTRAINT generated_rules_format      CHECK (length(btrim(format)) > 0),
    CONSTRAINT generated_rules_body        CHECK (length(body) > 0),
    -- A candidate is unreviewed; an approved rule was reviewed by an operator; a
    -- rejected rule may be auto-rejected at generation (no review) or rejected
    -- by an operator.
    CONSTRAINT generated_rules_review CHECK (
        (status = 'candidate' AND reviewed_at IS NULL)
        OR (status = 'approved' AND reviewed_at IS NOT NULL)
        OR (status = 'rejected')
    )
);

CREATE INDEX IF NOT EXISTS generated_rules_engagement_idx
    ON harness.generated_rules (engagement_id, status);
