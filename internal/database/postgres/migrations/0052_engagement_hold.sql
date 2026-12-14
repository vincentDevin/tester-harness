-- An operator hold on a running engagement: nothing new that reaches the
-- target starts until it is released. Orthogonal to status, which stays
-- in_progress; an abort is a status change (aborted), not a hold.
ALTER TABLE harness.engagements
    ADD COLUMN IF NOT EXISTS held_at     TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS hold_reason TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS held_by     TEXT NOT NULL DEFAULT '';
