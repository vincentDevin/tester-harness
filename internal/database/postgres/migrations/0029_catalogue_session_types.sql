ALTER TABLE harness.exploit_catalogue
    ADD COLUMN IF NOT EXISTS session_types TEXT[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS exploit_catalogue_session_types_idx
    ON harness.exploit_catalogue USING GIN (session_types)
    WHERE cardinality(session_types) > 0;
