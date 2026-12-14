-- A held action can be decided by an operator signature. NULL means a typed
-- decision. UNIQUE: one signature decides at most one request.
ALTER TABLE harness.approval_requests
    ADD COLUMN IF NOT EXISTS decision_signoff_id BIGINT UNIQUE REFERENCES harness.signoffs(id);
