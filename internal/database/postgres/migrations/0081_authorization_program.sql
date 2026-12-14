-- The bug-bounty program an authorization was imported from: read from its
-- document by the named format's parser, at the version stored beside it,
-- and recorded with the scope it maps to. NULL program = not imported.
ALTER TABLE harness.authorizations
    ADD COLUMN IF NOT EXISTS program                JSONB,
    ADD COLUMN IF NOT EXISTS program_format         TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS program_parser_version INT NOT NULL DEFAULT 0;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'authorizations_program_check') THEN
        ALTER TABLE harness.authorizations
            ADD CONSTRAINT authorizations_program_check
            CHECK ((program IS NULL AND program_format = '' AND program_parser_version = 0)
                OR (program IS NOT NULL AND program_format <> '' AND program_parser_version > 0
                    AND scope_source = 'upload'));
    END IF;
END $$;
