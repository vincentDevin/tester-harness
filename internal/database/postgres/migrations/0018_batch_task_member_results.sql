CREATE TABLE IF NOT EXISTS harness.batch_task_member_results (
    task_id         TEXT NOT NULL REFERENCES harness.batch_tasks(id) ON DELETE CASCADE,
    agent_id        TEXT NOT NULL,
    queue_id        TEXT NOT NULL,
    agent_name      TEXT NOT NULL DEFAULT '',
    backend         TEXT NOT NULL DEFAULT '',
    role            TEXT NOT NULL DEFAULT '',
    conversation_id TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending',
    output          TEXT NOT NULL DEFAULT '',
    error           TEXT NOT NULL DEFAULT '',
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (task_id, agent_id)
);
CREATE INDEX IF NOT EXISTS batch_task_member_results_queue_idx
    ON harness.batch_task_member_results (queue_id);
