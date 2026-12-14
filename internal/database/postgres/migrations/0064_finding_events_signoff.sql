-- A triage move an operator signed names its sign-off.
ALTER TABLE harness.finding_events ADD COLUMN IF NOT EXISTS signoff_id BIGINT REFERENCES harness.signoffs(id);
