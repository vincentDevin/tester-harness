CREATE TABLE IF NOT EXISTS harness.agents (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    backend_id  TEXT NOT NULL,
    role_name   TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS harness.agent_groups (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS harness.agent_group_members (
    group_id   TEXT NOT NULL REFERENCES harness.agent_groups(id) ON DELETE CASCADE,
    agent_id   TEXT NOT NULL REFERENCES harness.agents(id) ON DELETE CASCADE,
    position   INT  NOT NULL DEFAULT 0,
    PRIMARY KEY (group_id, agent_id)
);
CREATE INDEX IF NOT EXISTS agent_group_members_group_idx
    ON harness.agent_group_members (group_id, position);
ALTER TABLE harness.batch_task_queues
    ADD COLUMN IF NOT EXISTS group_id              TEXT REFERENCES harness.agent_groups(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS target_id             UUID REFERENCES harness.targets(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS coordination_strategy TEXT NOT NULL DEFAULT 'solo';
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'batch_task_queues_coordination_strategy_check'
    ) THEN
        ALTER TABLE harness.batch_task_queues
            ADD CONSTRAINT batch_task_queues_coordination_strategy_check
            CHECK (coordination_strategy IN ('solo','parallel','sequential','hierarchical'));
    END IF;
END$$;
