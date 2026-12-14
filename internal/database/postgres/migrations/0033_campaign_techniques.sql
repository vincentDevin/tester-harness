CREATE TABLE IF NOT EXISTS harness.campaign_techniques (
    engagement_id      BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    attck_technique_id TEXT        NOT NULL,
    rationale          TEXT        NOT NULL DEFAULT '',
    added_by           TEXT        NOT NULL DEFAULT '',
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, attck_technique_id)
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'campaign_techniques_id_shape') THEN
        ALTER TABLE harness.campaign_techniques
            ADD CONSTRAINT campaign_techniques_id_shape
            CHECK (attck_technique_id ~ '^T[0-9]{4}(\.[0-9]{3})?$');
    END IF;
END $$;
