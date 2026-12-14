-- Who fixes a finding and by when go on its history too, with the values
-- they changed from and to.
ALTER TABLE harness.finding_events ADD COLUMN IF NOT EXISTS from_value TEXT;
ALTER TABLE harness.finding_events ADD COLUMN IF NOT EXISTS to_value TEXT;
ALTER TABLE harness.finding_events DROP CONSTRAINT IF EXISTS finding_events_kind_check;
ALTER TABLE harness.finding_events ADD CONSTRAINT finding_events_kind_check
    CHECK (kind IN ('status_changed', 'regression', 'proof_held', 're_recorded', 'inherited',
                    'owner_changed', 'due_date_changed'));
-- A dismissal carried over from an earlier engagement names the finding it
-- came from.
ALTER TABLE harness.finding_events ADD COLUMN IF NOT EXISTS source_finding_id BIGINT
    REFERENCES harness.vulnerabilities(id) ON DELETE SET NULL;
