-- A signed RoE version points at the operator signature that put it in force.
-- NULL means the legacy attested sign-off (a typed name under the admin token).
-- UNIQUE: one signature backs at most one RoE version.
ALTER TABLE harness.roe_documents
    ADD COLUMN IF NOT EXISTS signoff_id BIGINT UNIQUE REFERENCES harness.signoffs(id);
