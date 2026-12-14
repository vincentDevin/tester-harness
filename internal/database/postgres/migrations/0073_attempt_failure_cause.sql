-- Why an attempt did not succeed, from a fixed set: failure_cause, with the
-- basis it was known on (the rule that refused it, the operator's hold, the
-- tool's exit, or the output signature that matched) and, for a signature,
-- the version of the signature set. An attempt that neither succeeded nor
-- is only planned carries a cause from now on; rows recorded before keep ''.
ALTER TABLE harness.exploit_attempts
    ADD COLUMN IF NOT EXISTS failure_cause TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS failure_basis TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS signature_set TEXT NOT NULL DEFAULT '';
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'exploit_attempts_failure_cause_check') THEN
        ALTER TABLE harness.exploit_attempts
            ADD CONSTRAINT exploit_attempts_failure_cause_check
            CHECK (failure_cause IN ('', 'policy', 'approval', 'authorization', 'plan', 'agent_input',
                                     'tool_error', 'target_unreachable', 'defended', 'not_vulnerable', 'unexplained'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'exploit_attempts_failure_cause_set_check') THEN
        ALTER TABLE harness.exploit_attempts
            ADD CONSTRAINT exploit_attempts_failure_cause_set_check
            CHECK (outcome IN ('succeeded', 'planned') OR failure_cause <> '') NOT VALID;
    END IF;
END $$;

-- What the agent made of an attempt, in its own words. A note never changes
-- the attempt's cause. Insert-only.
CREATE TABLE IF NOT EXISTS harness.attempt_notes (
    id            BIGSERIAL   PRIMARY KEY,
    attempt_id    BIGINT      NOT NULL REFERENCES harness.exploit_attempts(id) ON DELETE CASCADE,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    note          TEXT        NOT NULL CHECK (btrim(note) <> ''),
    agent_id      TEXT        NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS attempt_notes_attempt_idx ON harness.attempt_notes (attempt_id, created_at);
