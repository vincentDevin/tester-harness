-- A finding's triage history: every status change, who made it, and the
-- events that leave the status alone but belong on the record (a proof that
-- held against a dismissed finding).
CREATE TABLE IF NOT EXISTS harness.finding_events (
    id            BIGSERIAL PRIMARY KEY,
    finding_id    BIGINT NOT NULL REFERENCES harness.vulnerabilities(id) ON DELETE CASCADE,
    engagement_id BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind          TEXT   NOT NULL CHECK (kind IN ('status_changed', 'regression', 'proof_held')),
    from_status   TEXT   NOT NULL,
    to_status     TEXT   NOT NULL,
    actor_kind    TEXT   NOT NULL CHECK (actor_kind IN ('operator', 'exploit', 'retest')),
    actor         TEXT   NOT NULL,
    note          TEXT   NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS finding_events_finding_idx ON harness.finding_events (finding_id, id);

ALTER TABLE harness.vulnerabilities ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT now();
-- Set when a retest verifies the fix; cleared by a regression.
ALTER TABLE harness.vulnerabilities ADD COLUMN IF NOT EXISTS fix_verified_at TIMESTAMPTZ;
