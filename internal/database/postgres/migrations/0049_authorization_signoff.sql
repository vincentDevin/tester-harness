-- A client authorization can be attested by an operator signature instead of
-- a typed name. NULL means the legacy attested record. UNIQUE: one signature
-- backs at most one authorization.
ALTER TABLE harness.authorizations
    ADD COLUMN IF NOT EXISTS attest_signoff_id BIGINT UNIQUE REFERENCES harness.signoffs(id);
