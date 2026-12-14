CREATE TABLE IF NOT EXISTS harness.targets (
    id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name               TEXT NOT NULL,
    kind               TEXT NOT NULL CHECK (kind IN ('host', 'domain', 'org', 'app', 'endpoint')),
    primary_identifier TEXT NOT NULL,
    metadata           JSONB NOT NULL DEFAULT '{}'::jsonb,
    parent_target_id   UUID REFERENCES harness.targets(id) ON DELETE SET NULL,
    tags               JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS targets_parent_idx ON harness.targets (parent_target_id);
CREATE INDEX IF NOT EXISTS targets_kind_idx   ON harness.targets (kind);
CREATE INDEX IF NOT EXISTS targets_tags_idx   ON harness.targets USING gin (tags);
CREATE UNIQUE INDEX IF NOT EXISTS targets_unknown_sentinel_uidx
    ON harness.targets ((metadata->>'sentinel'))
    WHERE metadata->>'sentinel' = 'true';
ALTER TABLE harness.engagements
    ADD COLUMN IF NOT EXISTS target_id UUID
    REFERENCES harness.targets(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS engagements_target_id_idx
    ON harness.engagements (target_id);
ALTER TABLE harness.vulnerabilities
    ADD COLUMN IF NOT EXISTS target_id UUID
    REFERENCES harness.targets(id) ON DELETE CASCADE;
CREATE INDEX IF NOT EXISTS vulnerabilities_target_id_idx
    ON harness.vulnerabilities (target_id);
ALTER TABLE harness.knowledge_items
    ADD COLUMN IF NOT EXISTS target_id UUID
    REFERENCES harness.targets(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS knowledge_items_target_id_idx
    ON harness.knowledge_items (target_id);
DO $$
DECLARE
    v_targets_created    INT     := 0;
    v_engagements_linked INT     := 0;
    v_vulns_linked       INT     := 0;
    v_sentinel_used      BOOLEAN := FALSE;
    v_sentinel_id        UUID;
BEGIN
    WITH new_targets AS (
        INSERT INTO harness.targets (name, kind, primary_identifier)
        SELECT DISTINCT btrim(e.target), 'host', btrim(e.target)
        FROM harness.engagements e
        WHERE e.target IS NOT NULL
          AND btrim(e.target) <> ''
          AND NOT EXISTS (
              SELECT 1
              FROM harness.targets t
              WHERE t.primary_identifier = btrim(e.target)
          )
        RETURNING 1
    )
    SELECT COUNT(*) INTO v_targets_created FROM new_targets;
    IF EXISTS (
        SELECT 1
        FROM harness.engagements
        WHERE target_id IS NULL
          AND (target IS NULL OR btrim(target) = '')
    ) THEN
        INSERT INTO harness.targets (name, kind, primary_identifier, metadata)
        VALUES ('Unknown', 'host', 'unknown', '{"sentinel": true}'::jsonb)
        ON CONFLICT DO NOTHING;
        SELECT id INTO v_sentinel_id
        FROM harness.targets
        WHERE metadata->>'sentinel' = 'true'
        LIMIT 1;
        v_sentinel_used := TRUE;
        UPDATE harness.engagements
        SET target_id = v_sentinel_id
        WHERE target_id IS NULL
          AND (target IS NULL OR btrim(target) = '');
    END IF;
    WITH linked AS (
        UPDATE harness.engagements e
        SET target_id = t.id
        FROM harness.targets t
        WHERE e.target_id IS NULL
          AND t.primary_identifier = btrim(e.target)
        RETURNING 1
    )
    SELECT COUNT(*) INTO v_engagements_linked FROM linked;
    WITH linked AS (
        UPDATE harness.vulnerabilities v
        SET target_id = e.target_id
        FROM harness.engagements e
        WHERE v.engagement_id = e.id
          AND v.target_id IS NULL
          AND e.target_id IS NOT NULL
        RETURNING 1
    )
    SELECT COUNT(*) INTO v_vulns_linked FROM linked;
    RAISE NOTICE '0006_targets back-fill: targets_created=%, engagements_linked=%, vulns_linked=%, sentinel_used=%',
        v_targets_created, v_engagements_linked, v_vulns_linked, v_sentinel_used;
END $$;
