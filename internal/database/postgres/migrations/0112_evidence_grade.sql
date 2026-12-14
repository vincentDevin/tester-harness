-- How well-established a finding is, independent of severity and priority:
-- verified (shown directly by a record), correlated (facts verified, link
-- inferred), reported (agent-reported), not_established (must never render as
-- confirmed).
ALTER TABLE harness.vulnerabilities
    ADD COLUMN IF NOT EXISTS evidence_grade TEXT NOT NULL DEFAULT 'reported';
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'vulnerabilities_evidence_grade_check') THEN
        ALTER TABLE harness.vulnerabilities
            ADD CONSTRAINT vulnerabilities_evidence_grade_check
            CHECK (evidence_grade IN ('verified','correlated','reported','not_established'));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS vulnerabilities_evidence_grade_idx
    ON harness.vulnerabilities (evidence_grade);
