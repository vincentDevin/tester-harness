-- The operator an approval request was held for, when it holds an operator's
-- own signed action rather than an agent's. Under a policy that separates
-- duties, they may not decide it, as the signer of the Rules of Engagement
-- may not.
ALTER TABLE harness.approval_requests
    ADD COLUMN IF NOT EXISTS requested_by_operator_id BIGINT REFERENCES harness.operators(id);
