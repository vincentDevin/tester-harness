-- The operator's triage of a CVE match: who decided, why, when, and the
-- finding a promoted match became.
ALTER TABLE harness.cve_matches
    ADD COLUMN IF NOT EXISTS finding_id    BIGINT REFERENCES harness.vulnerabilities(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS decided_by    TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS decision_note TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS decided_at    TIMESTAMPTZ;
