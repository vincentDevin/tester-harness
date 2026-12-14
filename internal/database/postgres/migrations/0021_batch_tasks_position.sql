ALTER TABLE harness.batch_tasks ADD COLUMN IF NOT EXISTS position INT;
DO $$
DECLARE
    v_backfilled INT := 0;
BEGIN
    UPDATE harness.batch_tasks t
    SET    position = m.rn
    FROM (
        SELECT id,
               ROW_NUMBER() OVER (PARTITION BY queue_id ORDER BY id) - 1 AS rn
        FROM harness.batch_tasks
        WHERE position IS NULL
    ) m
    WHERE t.id = m.id AND t.position IS NULL;
    GET DIAGNOSTICS v_backfilled = ROW_COUNT;
    RAISE NOTICE '0021 batch_tasks position backfill: rows=%', v_backfilled;
END $$;
CREATE INDEX IF NOT EXISTS batch_tasks_queue_position_idx
    ON harness.batch_tasks (queue_id, position);
