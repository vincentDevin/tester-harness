-- Hot-reloadable capability layer: data-only revisions of tool metadata,
-- skill documents and prompt fragments, staged with provenance and swapped in
-- only by an operator's signature. The previous revision stays for rollback.
CREATE TABLE IF NOT EXISTS harness.capability_revisions (
    id                   BIGSERIAL PRIMARY KEY,
    fingerprint          TEXT   NOT NULL,
    kind                 TEXT   NOT NULL CHECK (kind IN ('tool', 'skill', 'prompt')),
    name                 TEXT   NOT NULL,
    manifest             JSONB  NOT NULL,
    content_sha256       TEXT   NOT NULL,
    provenance           JSONB  NOT NULL DEFAULT '{}'::jsonb,
    gate_results         JSONB  NOT NULL DEFAULT '{}'::jsonb,
    diff                 TEXT   NOT NULL DEFAULT '',
    behavior_changing    BOOLEAN NOT NULL DEFAULT false,
    status               TEXT   NOT NULL DEFAULT 'staged'
        CHECK (status IN ('staged', 'active', 'superseded', 'rejected', 'rolled_back', 'failed')),
    previous_revision_id BIGINT REFERENCES harness.capability_revisions(id) ON DELETE SET NULL,
    proposed_by          TEXT   NOT NULL DEFAULT '',
    proposed_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at           TIMESTAMPTZ,
    decided_by           TEXT,
    signoff_id           BIGINT REFERENCES harness.signoffs(id) ON DELETE SET NULL,
    note                 TEXT   NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS capability_revisions_fingerprint_idx
    ON harness.capability_revisions (fingerprint);
-- One active revision per capability, enforced by the database rather than by
-- a convention two writers could race.
CREATE UNIQUE INDEX IF NOT EXISTS capability_one_active_idx
    ON harness.capability_revisions (kind, name) WHERE status = 'active';
