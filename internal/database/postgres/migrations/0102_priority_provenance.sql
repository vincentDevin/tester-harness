-- A priority decision records the exploitation snapshot it was made from: the
-- KEV rows and EPSS reading in force, their dates, and a signature over them.
-- The snapshot is what makes an earlier decision reproducible after the
-- catalogues move on; the signature tells a re-decision whether the snapshot
-- changed even when the decision itself did not.
ALTER TABLE harness.finding_priority
    ADD COLUMN IF NOT EXISTS provenance JSONB NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS provenance_signature TEXT NOT NULL DEFAULT '';
