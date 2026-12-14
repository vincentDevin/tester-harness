ALTER TABLE harness.vulnerabilities
    ADD COLUMN IF NOT EXISTS status                  TEXT NOT NULL DEFAULT 'open',
    ADD COLUMN IF NOT EXISTS owner                   TEXT,
    ADD COLUMN IF NOT EXISTS cvss_vector             TEXT,
    ADD COLUMN IF NOT EXISTS cvss_score              NUMERIC(3,1),
    ADD COLUMN IF NOT EXISTS attck_technique_id      TEXT,
    ADD COLUMN IF NOT EXISTS remediation             TEXT,
    ADD COLUMN IF NOT EXISTS accepted_risk_rationale TEXT,
    ADD COLUMN IF NOT EXISTS due_date                DATE;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'vulnerabilities_status_check'
    ) THEN
        ALTER TABLE harness.vulnerabilities
            ADD CONSTRAINT vulnerabilities_status_check
            CHECK (status IN ('open', 'confirmed', 'remediated', 'accepted_risk', 'false_positive'));
    END IF;
END $$;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'vulnerabilities_accepted_risk_needs_rationale'
    ) THEN
        ALTER TABLE harness.vulnerabilities
            ADD CONSTRAINT vulnerabilities_accepted_risk_needs_rationale
            CHECK (
                status <> 'accepted_risk'
                OR (accepted_risk_rationale IS NOT NULL AND btrim(accepted_risk_rationale) <> '')
            );
    END IF;
END $$;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'vulnerabilities_cvss_score_range'
    ) THEN
        ALTER TABLE harness.vulnerabilities
            ADD CONSTRAINT vulnerabilities_cvss_score_range
            CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10));
    END IF;
END $$;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'vulnerabilities_attck_technique_shape'
    ) THEN
        ALTER TABLE harness.vulnerabilities
            ADD CONSTRAINT vulnerabilities_attck_technique_shape
            CHECK (attck_technique_id IS NULL OR attck_technique_id ~ '^T[0-9]{4}(\.[0-9]{3})?$');
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS vulnerabilities_status_idx
    ON harness.vulnerabilities (status);
CREATE INDEX IF NOT EXISTS vulnerabilities_target_fingerprint_idx
    ON harness.vulnerabilities (target_id, fingerprint);
CREATE INDEX IF NOT EXISTS vulnerabilities_attck_technique_idx
    ON harness.vulnerabilities (attck_technique_id)
    WHERE attck_technique_id IS NOT NULL;
CREATE TABLE IF NOT EXISTS harness.engagement_scope_coverage (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    test_id       TEXT        NOT NULL,
    state         TEXT        NOT NULL,
    reason        TEXT,
    recorded_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (engagement_id, test_id)
);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'engagement_scope_coverage_state_check'
    ) THEN
        ALTER TABLE harness.engagement_scope_coverage
            ADD CONSTRAINT engagement_scope_coverage_state_check
            CHECK (state IN ('run', 'not_run', 'out_of_scope'));
    END IF;
END $$;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'engagement_scope_coverage_reason_required'
    ) THEN
        ALTER TABLE harness.engagement_scope_coverage
            ADD CONSTRAINT engagement_scope_coverage_reason_required
            CHECK (state = 'run' OR (reason IS NOT NULL AND btrim(reason) <> ''));
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS engagement_scope_coverage_engagement_idx
    ON harness.engagement_scope_coverage (engagement_id);
CREATE INDEX IF NOT EXISTS engagement_scope_coverage_state_idx
    ON harness.engagement_scope_coverage (engagement_id, state);
