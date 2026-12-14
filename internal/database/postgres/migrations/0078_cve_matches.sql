-- A discovered service's product as its banner reads (internal/svcprint):
-- the canonical product, its upstream version, and the distribution that
-- built it. Filled when the service is recorded; correlation reads the
-- banner again, so a service recorded before this is still matched.
ALTER TABLE harness.discovered_services
    ADD COLUMN IF NOT EXISTS product         TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS product_version TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS product_distro  TEXT NOT NULL DEFAULT '';

-- What an advisory names, as the same canonical product. A record imported
-- before this has none until it is imported again.
ALTER TABLE harness.cve_affected ADD COLUMN IF NOT EXISTS canonical TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS cve_affected_canonical_idx ON harness.cve_affected (canonical) WHERE canonical <> '';

-- An agent's statement of what a CVE affects, from an advisory it read. It
-- correlates in its own engagement only, and never changes imported data.
CREATE TABLE IF NOT EXISTS harness.cve_assertions (
    id              BIGSERIAL   PRIMARY KEY,
    engagement_id   BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    cve_id          TEXT        NOT NULL CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    vendor          TEXT        NOT NULL DEFAULT '',
    product         TEXT        NOT NULL,
    canonical       TEXT        NOT NULL,
    constraint_text TEXT        NOT NULL,
    reference       TEXT        NOT NULL DEFAULT '',
    asserted_by     TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, cve_id, canonical)
);

-- A CVE that may touch a discovered service of an engagement. The operator's
-- triage (dismissed, promoted) outlives a re-correlation; an open match that
-- no longer holds is dropped.
CREATE TABLE IF NOT EXISTS harness.cve_matches (
    id            BIGSERIAL   PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    cve_id        TEXT        NOT NULL,
    service_id    BIGINT      NOT NULL REFERENCES harness.discovered_services(id) ON DELETE CASCADE,
    confidence    TEXT        NOT NULL CHECK (confidence IN ('version_in_range', 'product_only', 'version_out_of_range')),
    basis         JSONB       NOT NULL,
    status        TEXT        NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'dismissed', 'promoted')),
    matched_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, cve_id, service_id)
);
CREATE INDEX IF NOT EXISTS cve_matches_engagement_idx ON harness.cve_matches (engagement_id, confidence);
