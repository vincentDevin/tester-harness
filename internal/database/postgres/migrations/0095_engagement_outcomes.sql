-- The engagement outcome ledger: one structured, reproducible record per
-- engagement, computed from recorded facts when it closes. It is plain stored
-- facts -- no model summary -- so the same engagement state always yields the
-- same values. A row is pruned with its engagement. Finishing an engagement
-- again rewrites its one row; read surfaces and an explicit recompute land
-- with their own layer.
CREATE TABLE IF NOT EXISTS harness.engagement_outcomes (
    engagement_id  BIGINT      PRIMARY KEY REFERENCES harness.engagements(id) ON DELETE CASCADE,
    -- What was tested and under which role, posture and methodology.
    target         TEXT        NOT NULL,
    target_version TEXT        NOT NULL DEFAULT '',
    role_id        TEXT        NOT NULL DEFAULT '',
    opsec          TEXT        NOT NULL DEFAULT '',
    roe_id         BIGINT,
    roe_content_hash TEXT      NOT NULL DEFAULT '',
    -- What the campaign planned, and what the engagement produced.
    campaign_techniques        TEXT[] NOT NULL DEFAULT '{}',
    findings_by_disposition    JSONB  NOT NULL,
    findings_by_severity       JSONB  NOT NULL,
    retest                     JSONB,
    attempts                   JSONB  NOT NULL,
    coverage                   JSONB,
    scope_coverage             JSONB  NOT NULL,
    cost                       JSONB  NOT NULL,
    priority_mix               JSONB,
    computed_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
