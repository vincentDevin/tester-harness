-- What a persistence test ran and wrote, recorded when it is created: the
-- rendered deploy command, the interpreter it runs under, and the files the
-- technique writes (as the technique names them, with $HOME unexpanded). They
-- let the harness grade process_creation and file_event detection rules
-- against its own record.
ALTER TABLE harness.persistence_tests
    ADD COLUMN IF NOT EXISTS deploy_cmd  TEXT   NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS interpreter TEXT   NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS files       TEXT[] NOT NULL DEFAULT '{}';
