-- Who must approve a held action, stamped from the signed Rules of
-- Engagement in force when it was held: how many distinct operators, and the
-- operator who signed those rules and so may not approve what they cover.
ALTER TABLE harness.approval_requests
    ADD COLUMN IF NOT EXISTS required_approvals INT NOT NULL DEFAULT 1 CHECK (required_approvals BETWEEN 1 AND 3),
    ADD COLUMN IF NOT EXISTS excluded_operator_id BIGINT REFERENCES harness.operators(id);
