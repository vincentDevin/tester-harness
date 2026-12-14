-- A client authorization's machine-checked scope: where it lets testing reach.
-- Recorded at upload (covered by that attestation) or once later (its own
-- authorization_scope attestation); scope_source says which. NULL scope = not
-- machine-checked.
ALTER TABLE harness.authorizations
    ADD COLUMN IF NOT EXISTS scope             JSONB,
    ADD COLUMN IF NOT EXISTS scope_sha256      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope_source      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope_attested_by TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS scope_recorded_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS scope_signoff_id  BIGINT UNIQUE REFERENCES harness.signoffs(id);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'authorizations_scope_source_check') THEN
        ALTER TABLE harness.authorizations
            ADD CONSTRAINT authorizations_scope_source_check
            CHECK ((scope IS NULL AND scope_source = '') OR (scope IS NOT NULL AND scope_source IN ('upload', 'late')));
    END IF;
END $$;
