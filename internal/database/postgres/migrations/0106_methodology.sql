-- Methodology as versioned data: the surfaces a lesson may tune are rows with
-- a version, and exactly one version per surface is active. A boot seed writes
-- the compiled defaults as version 1, so an adoption is a version bump and a
-- rollback is moving the active pointer back — never a code edit.
CREATE TABLE IF NOT EXISTS harness.methodology_versions (
    id          BIGSERIAL PRIMARY KEY,
    surface     TEXT   NOT NULL,
    version     INTEGER NOT NULL CHECK (version > 0),
    content     JSONB  NOT NULL,
    note        TEXT   NOT NULL DEFAULT '',
    created_by  TEXT   NOT NULL DEFAULT '',
    signoff_id  BIGINT REFERENCES harness.signoffs(id) ON DELETE SET NULL,
    adopted_at  TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    active      BOOLEAN NOT NULL DEFAULT false,
    UNIQUE (surface, version)
);
-- One active version per surface, enforced by the database rather than by a
-- convention two writers could race.
CREATE UNIQUE INDEX IF NOT EXISTS methodology_one_active_idx
    ON harness.methodology_versions (surface) WHERE active;
