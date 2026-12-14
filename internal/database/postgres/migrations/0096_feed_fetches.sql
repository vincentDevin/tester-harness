-- Each background feed pull, kept with its fetch provenance: the source URL,
-- the fetch time and the digest of the fetched body, beside the import's
-- result counts. A pull that failed to fetch or parse keeps its error and an
-- empty digest, so every attempt is traceable.
CREATE TABLE IF NOT EXISTS harness.feed_fetches (
    id         BIGSERIAL   PRIMARY KEY,
    source     TEXT        NOT NULL,
    format     TEXT        NOT NULL,
    url        TEXT        NOT NULL,
    fetched_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    sha256     TEXT        NOT NULL DEFAULT '',
    records    INT         NOT NULL DEFAULT 0,
    ignored    INT         NOT NULL DEFAULT 0,
    unordered  INT         NOT NULL DEFAULT 0,
    error      TEXT        NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS feed_fetches_source_idx ON harness.feed_fetches (source, fetched_at DESC);
