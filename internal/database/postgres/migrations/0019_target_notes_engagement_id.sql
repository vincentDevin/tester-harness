ALTER TABLE harness.target_notes
    ADD COLUMN IF NOT EXISTS engagement_id BIGINT
    REFERENCES harness.engagements(id) ON DELETE SET NULL;
