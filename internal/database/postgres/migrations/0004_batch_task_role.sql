ALTER TABLE harness.batch_task_queues
    ADD COLUMN IF NOT EXISTS role TEXT;
