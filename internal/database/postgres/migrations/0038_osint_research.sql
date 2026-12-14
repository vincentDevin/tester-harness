-- OSINT assets + research documents (/ B1).
--
-- osint_assets holds the structured, deduplicated assets a passive OSINT sweep
-- turns up (subdomains, URLs, emails, …) that are not hosts yet — resolved
-- hosts still go to harness.discovered_hosts. research_notes is the append-only
-- backing of the per-engagement "research document": a living, local,
-- markdown-style record the platform builds up (per topic) and renders on demand.

CREATE TABLE IF NOT EXISTS harness.osint_assets (
    id            BIGSERIAL   PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind          TEXT        NOT NULL,
    value         TEXT        NOT NULL,
    source        TEXT        NOT NULL DEFAULT '',
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, kind, value)
);

CREATE INDEX IF NOT EXISTS osint_assets_engagement_idx
    ON harness.osint_assets (engagement_id, kind, last_seen DESC);

CREATE TABLE IF NOT EXISTS harness.research_notes (
    id            BIGSERIAL   PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    topic         TEXT        NOT NULL DEFAULT 'general',
    heading       TEXT        NOT NULL DEFAULT '',
    body          TEXT        NOT NULL,
    source        TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS research_notes_engagement_idx
    ON harness.research_notes (engagement_id, topic, created_at);
