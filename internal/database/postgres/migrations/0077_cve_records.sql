-- CVE data imported from advisory feeds, kept with who said what. A CVE has
-- one record; each source that described it keeps its own affected ranges and
-- severities, so a second source adds to the first and never overwrites it.
CREATE TABLE IF NOT EXISTS harness.cve_records (
    id         TEXT        PRIMARY KEY CHECK (id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
    summary    TEXT        NOT NULL DEFAULT '',
    -- The source the summary and dates came from: the latest-modified one.
    summary_source TEXT    NOT NULL DEFAULT '',
    published  TIMESTAMPTZ,
    modified   TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Each import of a CVE from a source: the format, the digest of the upload it
-- came in, and who imported it.
CREATE TABLE IF NOT EXISTS harness.cve_sources (
    cve_id      TEXT        NOT NULL REFERENCES harness.cve_records(id) ON DELETE CASCADE,
    source      TEXT        NOT NULL CHECK (source IN ('osv', 'cve5')),
    record_id   TEXT        NOT NULL DEFAULT '',
    sha256      TEXT        NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    imported_by TEXT        NOT NULL DEFAULT '',
    fetched_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (cve_id, source)
);

-- What a source says is affected: a product (and its vendor or ecosystem) and
-- the versions, as comparator lists (internal/vercmp).
CREATE TABLE IF NOT EXISTS harness.cve_affected (
    id         BIGSERIAL PRIMARY KEY,
    cve_id     TEXT      NOT NULL,
    source     TEXT      NOT NULL,
    vendor     TEXT      NOT NULL DEFAULT '',
    product    TEXT      NOT NULL,
    ecosystem  TEXT      NOT NULL DEFAULT '',
    constraint_text TEXT NOT NULL,
    FOREIGN KEY (cve_id, source) REFERENCES harness.cve_sources(cve_id, source) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS cve_affected_product_idx ON harness.cve_affected (lower(product));
CREATE INDEX IF NOT EXISTS cve_affected_cve_idx ON harness.cve_affected (cve_id);

-- A source's severity of a CVE, beside any other source's.
CREATE TABLE IF NOT EXISTS harness.cve_severities (
    cve_id TEXT    NOT NULL,
    source TEXT    NOT NULL,
    kind   TEXT    NOT NULL,
    score  NUMERIC CHECK (score IS NULL OR score BETWEEN 0 AND 10),
    vector TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (cve_id, source, kind),
    FOREIGN KEY (cve_id, source) REFERENCES harness.cve_sources(cve_id, source) ON DELETE CASCADE
);

-- Exploitation intelligence by CVE, from a KEV or EPSS snapshot.
CREATE TABLE IF NOT EXISTS harness.exploit_intel (
    cve_id          TEXT        PRIMARY KEY,
    kev             BOOLEAN     NOT NULL DEFAULT false,
    kev_added       DATE,
    epss            NUMERIC     CHECK (epss IS NULL OR epss BETWEEN 0 AND 1),
    epss_percentile NUMERIC     CHECK (epss_percentile IS NULL OR epss_percentile BETWEEN 0 AND 1),
    as_of           DATE,
    source          TEXT        NOT NULL DEFAULT '',
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
