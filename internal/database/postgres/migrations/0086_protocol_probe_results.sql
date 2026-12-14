-- The structured result of a native protocol-probe tool run (h2-resilience,
-- h2-smuggle, grpc-fuzz). These tools drive the wire directly and bypass the
-- capture proxy, so their frame- and stream-level signals never land in
-- http_exchanges. This row makes the result queryable evidence a detection
-- rule can grade, instead of an opaque stdout blob. execution_id is the tool
-- run that produced it, so ingesting one twice records it once. tool is the
-- MCP tool name, class the probe's class, technique or method, and verdict the
-- tool's own verdict. detail is the full typed result as JSON, and
-- evidence_sha256 the same document in the evidence index.
CREATE TABLE IF NOT EXISTS harness.protocol_probe_results (
    id              BIGSERIAL   PRIMARY KEY,
    engagement_id   BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    execution_id    TEXT        NOT NULL,
    tool            TEXT        NOT NULL,
    target          TEXT        NOT NULL DEFAULT '',
    protocol        TEXT        NOT NULL DEFAULT '',
    class           TEXT        NOT NULL DEFAULT '',
    verdict         TEXT        NOT NULL DEFAULT '',
    detail          JSONB       NOT NULL,
    evidence_sha256 TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, execution_id)
);
CREATE INDEX IF NOT EXISTS protocol_probe_results_engagement_idx ON harness.protocol_probe_results (engagement_id, created_at);
CREATE INDEX IF NOT EXISTS protocol_probe_results_tool_idx ON harness.protocol_probe_results (engagement_id, tool);

-- Protocol-probe results are a new evidence kind, cited from a new table.
ALTER TABLE harness.evidence_refs DROP CONSTRAINT IF EXISTS evidence_refs_kind_check;
ALTER TABLE harness.evidence_refs ADD CONSTRAINT evidence_refs_kind_check
    CHECK (kind IN ('tool_output', 'proof', 'report', 'payload', 'http_exchange', 'screenshot', 'protocol_probe'));
ALTER TABLE harness.evidence_refs DROP CONSTRAINT IF EXISTS evidence_refs_ref_table_check;
ALTER TABLE harness.evidence_refs ADD CONSTRAINT evidence_refs_ref_table_check
    CHECK (ref_table IN ('tool_runs', 'exploit_attempts', 'payload_artifacts', 'engagements', 'vulnerabilities', 'http_exchanges', 'protocol_probe_results'));
