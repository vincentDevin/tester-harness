-- The activity log is append-only: engagement_id and target_id are hashed chain
-- columns. ON DELETE SET NULL rewrote sealed rows when a referenced engagement
-- or target was deleted; restrict deletion instead so the record stays intact.
ALTER TABLE harness.activity_events
    DROP CONSTRAINT IF EXISTS activity_events_engagement_id_fkey,
    DROP CONSTRAINT IF EXISTS activity_events_target_id_fkey;
ALTER TABLE harness.activity_events
    ADD CONSTRAINT activity_events_engagement_id_fkey
        FOREIGN KEY (engagement_id) REFERENCES harness.engagements(id) ON DELETE RESTRICT,
    ADD CONSTRAINT activity_events_target_id_fkey
        FOREIGN KEY (target_id) REFERENCES harness.targets(id) ON DELETE RESTRICT;
