-- The signed proof of possession each key was enrolled with: the key signs a
-- statement naming itself and its operator, so the binding can be checked
-- offline. NULL for keys enrolled before proofs were kept.
ALTER TABLE harness.operator_keys ADD COLUMN IF NOT EXISTS enrol_envelope JSONB;
