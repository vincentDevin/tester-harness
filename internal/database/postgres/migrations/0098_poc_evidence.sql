-- An approved proof-of-concept artifact is evidence: its exact body is stored
-- under its body_sha256 and cited from its row, so it travels in the
-- engagement's audit bundle. Two new evidence-ref values: the poc kind and the
-- poc_artifacts source table.
ALTER TABLE harness.evidence_refs DROP CONSTRAINT IF EXISTS evidence_refs_kind_check;
ALTER TABLE harness.evidence_refs ADD CONSTRAINT evidence_refs_kind_check
    CHECK (kind IN ('tool_output', 'proof', 'report', 'payload', 'http_exchange', 'screenshot', 'protocol_probe', 'poc'));
ALTER TABLE harness.evidence_refs DROP CONSTRAINT IF EXISTS evidence_refs_ref_table_check;
ALTER TABLE harness.evidence_refs ADD CONSTRAINT evidence_refs_ref_table_check
    CHECK (ref_table IN ('tool_runs', 'exploit_attempts', 'payload_artifacts', 'engagements', 'vulnerabilities', 'http_exchanges', 'protocol_probe_results', 'poc_artifacts'));
