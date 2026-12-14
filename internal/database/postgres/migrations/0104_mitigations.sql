-- Mitigations: the defensive half of the research loop. A mitigation is a
-- candidate generated deterministically for a confirmed finding, carrying its
-- provenance and two gate states. Only the gates may move it out of candidate:
-- gate 1 is an adjudicated detection whose basis is the technique or a marker,
-- gate 2 a finished retest that read fixed. No tool writes validated/rejected.
CREATE TABLE IF NOT EXISTS harness.mitigations (
    id                BIGSERIAL PRIMARY KEY,
    engagement_id     BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    finding_id        BIGINT NOT NULL REFERENCES harness.vulnerabilities(id) ON DELETE CASCADE,
    cve_id            TEXT   NOT NULL DEFAULT '',
    kind              TEXT   NOT NULL,
    detection_rule_id BIGINT REFERENCES harness.generated_rules(id) ON DELETE SET NULL,
    remediation_text  TEXT   NOT NULL DEFAULT '',
    provenance        JSONB  NOT NULL DEFAULT '{}'::jsonb,
    gate1             JSONB  NOT NULL DEFAULT '{}'::jsonb,
    gate2             JSONB  NOT NULL DEFAULT '{}'::jsonb,
    status            TEXT   NOT NULL DEFAULT 'candidate',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT mitigations_kind_valid CHECK (kind IN ('detection','remediation','both')),
    CONSTRAINT mitigations_status_valid CHECK (status IN ('candidate','validated','rejected'))
);
-- One candidate per finding, kind and rule: re-proposing returns and re-evaluates
-- the existing row rather than growing duplicates.
CREATE UNIQUE INDEX IF NOT EXISTS mitigations_finding_kind_rule_idx
    ON harness.mitigations (finding_id, kind, COALESCE(detection_rule_id, 0));
CREATE INDEX IF NOT EXISTS mitigations_engagement_status_idx
    ON harness.mitigations (engagement_id, status, created_at DESC, id DESC);
