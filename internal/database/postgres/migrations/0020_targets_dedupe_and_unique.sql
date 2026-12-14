DO $$
DECLARE
    v_groups    INT := 0;
    v_dupes     INT := 0;
    v_repointed INT := 0;
    v_rc        INT := 0;
    v_deleted   INT := 0;
BEGIN
    CREATE TEMP TABLE _t_dupe_map ON COMMIT DROP AS
    WITH ranked AS (
        SELECT id,
               first_value(id) OVER (
                   PARTITION BY primary_identifier
                   ORDER BY (metadata->>'sentinel' = 'true') DESC,
                            created_at ASC, id ASC
               ) AS canonical_id
        FROM harness.targets
        WHERE deleted_at IS NULL
    )
    SELECT id AS dup_id, canonical_id FROM ranked WHERE id <> canonical_id;
    SELECT count(*), count(DISTINCT canonical_id) INTO v_dupes, v_groups FROM _t_dupe_map;
    UPDATE harness.engagements       x SET target_id        = m.canonical_id FROM _t_dupe_map m WHERE x.target_id = m.dup_id;        GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    UPDATE harness.vulnerabilities   x SET target_id        = m.canonical_id FROM _t_dupe_map m WHERE x.target_id = m.dup_id;        GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    UPDATE harness.knowledge_items   x SET target_id        = m.canonical_id FROM _t_dupe_map m WHERE x.target_id = m.dup_id;        GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    UPDATE harness.target_notes      x SET target_id        = m.canonical_id FROM _t_dupe_map m WHERE x.target_id = m.dup_id;        GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    UPDATE harness.batch_task_queues x SET target_id        = m.canonical_id FROM _t_dupe_map m WHERE x.target_id = m.dup_id;        GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    UPDATE harness.activity_events   x SET target_id        = m.canonical_id FROM _t_dupe_map m WHERE x.target_id = m.dup_id;        GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    UPDATE harness.mcp_sessions      x SET target_id        = m.canonical_id FROM _t_dupe_map m WHERE x.target_id = m.dup_id;        GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    UPDATE harness.targets           x SET parent_target_id = m.canonical_id FROM _t_dupe_map m WHERE x.parent_target_id = m.dup_id; GET DIAGNOSTICS v_rc = ROW_COUNT; v_repointed := v_repointed + v_rc;
    DELETE FROM harness.targets WHERE id IN (SELECT dup_id FROM _t_dupe_map);
    GET DIAGNOSTICS v_deleted = ROW_COUNT;
    RAISE NOTICE '0020 targets dedupe: groups=%, duplicates=%, fk_rows_repointed=%, rows_deleted=%',
        v_groups, v_dupes, v_repointed, v_deleted;
END $$;
CREATE UNIQUE INDEX IF NOT EXISTS targets_primary_identifier_uidx
    ON harness.targets (primary_identifier)
    WHERE deleted_at IS NULL;
