-- Self-cleaning persistence/beacon detection tests. The teardown command is
-- stored at row creation (before the artifact is deployed) so cleanup is always
-- possible, even after a crash. expires_at is a hard deadline the reaper honors
-- so nothing is ever left behind on a target.
CREATE TABLE IF NOT EXISTS harness.persistence_tests (
    id            BIGSERIAL   PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    box           TEXT        NOT NULL,          -- operator-declared sandbox/host the artifact lives on
    target        TEXT        NOT NULL DEFAULT '',
    technique_id  TEXT        NOT NULL,          -- catalog technique id
    attck         TEXT        NOT NULL DEFAULT '',
    kind          TEXT        NOT NULL,          -- beacon | persistence
    marker        TEXT        NOT NULL,          -- unique per-test marker/token
    teardown_cmd  TEXT        NOT NULL,          -- rendered teardown, stored BEFORE deploy
    verify_cmd    TEXT        NOT NULL DEFAULT '',
    status        TEXT        NOT NULL DEFAULT 'pending',
    deployed_at   TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ NOT NULL,          -- hard deadline for the reaper
    proven_at     TIMESTAMPTZ,
    torn_down_at  TIMESTAMPTZ,
    note          TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'persistence_tests_status_check') THEN
        ALTER TABLE harness.persistence_tests
            ADD CONSTRAINT persistence_tests_status_check
            CHECK (status IN ('pending', 'deployed', 'proven', 'torn_down', 'reaped', 'failed'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'persistence_tests_kind_check') THEN
        ALTER TABLE harness.persistence_tests
            ADD CONSTRAINT persistence_tests_kind_check
            CHECK (kind IN ('beacon', 'persistence'));
    END IF;
END $$;
-- The reaper scans live (not-yet-torn-down) rows by deadline.
CREATE INDEX IF NOT EXISTS persistence_tests_live_idx
    ON harness.persistence_tests (expires_at)
    WHERE status IN ('pending', 'deployed', 'proven');
CREATE INDEX IF NOT EXISTS persistence_tests_engagement_idx
    ON harness.persistence_tests (engagement_id, created_at DESC);
