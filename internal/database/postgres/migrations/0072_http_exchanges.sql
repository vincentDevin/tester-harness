-- The HTTP exchanges an engagement's tools made through its capture proxy.
-- Each exchange is an evidence document; this row indexes it. capture_id is
-- the proxy's id for the exchange, so ingesting one twice records it once.
-- execution_id is the tool run whose time window held the exchange:
-- execution_match says whether that run was the only one running (sole), one
-- of several (overlap), or whether none was (none, and execution_id is NULL).
CREATE TABLE IF NOT EXISTS harness.http_exchanges (
    id              BIGSERIAL   PRIMARY KEY,
    engagement_id   BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    capture_id      TEXT        NOT NULL,
    execution_id    TEXT,
    execution_match TEXT        NOT NULL DEFAULT 'none' CHECK (execution_match IN ('sole', 'overlap', 'none')),
    method          TEXT        NOT NULL DEFAULT '',
    host            TEXT        NOT NULL,
    path            TEXT        NOT NULL DEFAULT '',
    status          INTEGER,
    started_at      TIMESTAMPTZ NOT NULL,
    duration_ms     INTEGER     NOT NULL DEFAULT 0,
    tunnelled       BOOLEAN     NOT NULL DEFAULT false,
    error           TEXT        NOT NULL DEFAULT '',
    evidence_sha256 TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, capture_id),
    CHECK ((execution_id IS NULL) = (execution_match = 'none'))
);
CREATE INDEX IF NOT EXISTS http_exchanges_engagement_idx ON harness.http_exchanges (engagement_id, started_at);
CREATE INDEX IF NOT EXISTS http_exchanges_execution_idx ON harness.http_exchanges (execution_id) WHERE execution_id IS NOT NULL;

-- Exchanges are evidence sources.
ALTER TABLE harness.evidence_refs DROP CONSTRAINT IF EXISTS evidence_refs_ref_table_check;
ALTER TABLE harness.evidence_refs ADD CONSTRAINT evidence_refs_ref_table_check
    CHECK (ref_table IN ('tool_runs', 'exploit_attempts', 'payload_artifacts', 'engagements', 'vulnerabilities', 'http_exchanges'));
