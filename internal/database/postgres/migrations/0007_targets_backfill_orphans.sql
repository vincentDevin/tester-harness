ALTER TABLE harness.targets
    ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ NULL;
CREATE INDEX IF NOT EXISTS targets_deleted_at_idx
    ON harness.targets (deleted_at);
DO $$
DECLARE
    v_targets_created    INT := 0;
    v_engagements_linked INT := 0;
    v_vulns_linked       INT := 0;
BEGIN
    WITH new_targets AS (
        INSERT INTO harness.targets (name, kind, primary_identifier)
        SELECT DISTINCT btrim(e.target), 'host', btrim(e.target)
        FROM harness.engagements e
        WHERE e.target_id IS NULL
          AND e.target IS NOT NULL
          AND btrim(e.target) <> ''
          AND NOT EXISTS (
              SELECT 1
              FROM harness.targets t
              WHERE t.primary_identifier = btrim(e.target)
                AND t.deleted_at IS NULL
          )
        RETURNING 1
    )
    SELECT COUNT(*) INTO v_targets_created FROM new_targets;
    WITH linked AS (
        UPDATE harness.engagements e
        SET target_id = t.id
        FROM harness.targets t
        WHERE e.target_id IS NULL
          AND t.deleted_at IS NULL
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
    RAISE NOTICE '0007 gap-close: targets_created=%, engagements_linked=%, vulns_linked=%',
        v_targets_created, v_engagements_linked, v_vulns_linked;
END $$;
