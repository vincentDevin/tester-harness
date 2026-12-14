DO $$
DECLARE
    v_eng_linked  INT := 0;
    v_vuln_linked INT := 0;
BEGIN
    WITH linked AS (
        UPDATE harness.engagements e
        SET target_id = t.id
        FROM harness.targets t
        WHERE e.target_id IS NULL
          AND t.deleted_at IS NULL
          AND t.primary_identifier = btrim(e.target)
        RETURNING 1
    )
    SELECT COUNT(*) INTO v_eng_linked FROM linked;
    WITH linked AS (
        UPDATE harness.vulnerabilities v
        SET target_id = e.target_id
        FROM harness.engagements e
        WHERE v.engagement_id = e.id
          AND v.target_id IS NULL
          AND e.target_id IS NOT NULL
        RETURNING 1
    )
    SELECT COUNT(*) INTO v_vuln_linked FROM linked;
    RAISE NOTICE '0010 pre-flight back-fill: engagements_linked=%, vulns_linked=%',
        v_eng_linked, v_vuln_linked;
END $$;
ALTER TABLE harness.engagements
    ALTER COLUMN target_id SET NOT NULL;
ALTER TABLE harness.vulnerabilities
    ALTER COLUMN target_id SET NOT NULL;
