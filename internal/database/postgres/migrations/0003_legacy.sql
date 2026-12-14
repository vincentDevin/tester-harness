CREATE TABLE IF NOT EXISTS harness.conversations (
    id                TEXT      PRIMARY KEY,
    title             TEXT      NOT NULL,
    pinned            BOOLEAN   NOT NULL DEFAULT FALSE,
    last_react_input  TEXT,
    last_react_output TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS conversations_updated_at_idx
    ON harness.conversations (updated_at DESC);
CREATE INDEX IF NOT EXISTS conversations_pinned_idx
    ON harness.conversations (pinned);
CREATE TABLE IF NOT EXISTS harness.messages (
    id                TEXT      PRIMARY KEY,
    conversation_id   TEXT      NOT NULL REFERENCES harness.conversations(id) ON DELETE CASCADE,
    role              TEXT      NOT NULL,
    content           TEXT      NOT NULL,
    mcp_execution_ids TEXT[]    NOT NULL DEFAULT '{}',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS messages_conversation_id_idx
    ON harness.messages (conversation_id, created_at);
CREATE TABLE IF NOT EXISTS harness.process_details (
    id                TEXT      PRIMARY KEY,
    message_id        TEXT      NOT NULL REFERENCES harness.messages(id) ON DELETE CASCADE,
    conversation_id   TEXT      NOT NULL REFERENCES harness.conversations(id) ON DELETE CASCADE,
    event_type        TEXT      NOT NULL,
    message           TEXT,
    data              JSONB,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS process_details_message_id_idx
    ON harness.process_details (message_id);
CREATE INDEX IF NOT EXISTS process_details_conversation_id_idx
    ON harness.process_details (conversation_id);
CREATE TABLE IF NOT EXISTS harness.conversation_groups (
    id          TEXT      PRIMARY KEY,
    name        TEXT      NOT NULL,
    icon        TEXT,
    pinned      BOOLEAN   NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS harness.conversation_group_mappings (
    id              TEXT      PRIMARY KEY,
    conversation_id TEXT      NOT NULL REFERENCES harness.conversations(id) ON DELETE CASCADE,
    group_id        TEXT      NOT NULL REFERENCES harness.conversation_groups(id) ON DELETE CASCADE,
    pinned          BOOLEAN   NOT NULL DEFAULT FALSE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (conversation_id, group_id)
);
CREATE INDEX IF NOT EXISTS conversation_group_mappings_conversation_idx
    ON harness.conversation_group_mappings (conversation_id);
CREATE INDEX IF NOT EXISTS conversation_group_mappings_group_idx
    ON harness.conversation_group_mappings (group_id);
CREATE TABLE IF NOT EXISTS harness.tool_executions (
    id          TEXT      PRIMARY KEY,
    tool_name   TEXT      NOT NULL,
    arguments   JSONB     NOT NULL,
    status      TEXT      NOT NULL,
    result      TEXT,
    error       TEXT,
    start_time  TIMESTAMPTZ NOT NULL,
    end_time    TIMESTAMPTZ,
    duration_ms BIGINT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS tool_executions_tool_name_idx
    ON harness.tool_executions (tool_name);
CREATE INDEX IF NOT EXISTS tool_executions_start_time_idx
    ON harness.tool_executions (start_time DESC);
CREATE INDEX IF NOT EXISTS tool_executions_status_idx
    ON harness.tool_executions (status);
CREATE TABLE IF NOT EXISTS harness.tool_stats (
    tool_name      TEXT      PRIMARY KEY,
    total_calls    BIGINT    NOT NULL DEFAULT 0,
    success_calls  BIGINT    NOT NULL DEFAULT 0,
    failed_calls   BIGINT    NOT NULL DEFAULT 0,
    last_call_time TIMESTAMPTZ,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS harness.skill_stats (
    skill_name     TEXT      PRIMARY KEY,
    total_calls    BIGINT    NOT NULL DEFAULT 0,
    success_calls  BIGINT    NOT NULL DEFAULT 0,
    failed_calls   BIGINT    NOT NULL DEFAULT 0,
    last_call_time TIMESTAMPTZ,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS harness.attack_chain_nodes (
    id                TEXT      PRIMARY KEY,
    conversation_id   TEXT      NOT NULL REFERENCES harness.conversations(id) ON DELETE CASCADE,
    node_type         TEXT      NOT NULL,
    node_name         TEXT      NOT NULL,
    tool_execution_id TEXT      REFERENCES harness.tool_executions(id) ON DELETE SET NULL,
    metadata          JSONB,
    risk_score        INT       NOT NULL DEFAULT 0,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS attack_chain_nodes_conversation_idx
    ON harness.attack_chain_nodes (conversation_id);
CREATE TABLE IF NOT EXISTS harness.attack_chain_edges (
    id              TEXT      PRIMARY KEY,
    conversation_id TEXT      NOT NULL REFERENCES harness.conversations(id) ON DELETE CASCADE,
    source_node_id  TEXT      NOT NULL REFERENCES harness.attack_chain_nodes(id) ON DELETE CASCADE,
    target_node_id  TEXT      NOT NULL REFERENCES harness.attack_chain_nodes(id) ON DELETE CASCADE,
    edge_type       TEXT      NOT NULL,
    weight          INT       NOT NULL DEFAULT 1,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS attack_chain_edges_conversation_idx
    ON harness.attack_chain_edges (conversation_id);
CREATE INDEX IF NOT EXISTS attack_chain_edges_source_idx
    ON harness.attack_chain_edges (source_node_id);
CREATE INDEX IF NOT EXISTS attack_chain_edges_target_idx
    ON harness.attack_chain_edges (target_node_id);
CREATE TABLE IF NOT EXISTS harness.legacy_vulnerabilities (
    id                  TEXT      PRIMARY KEY,
    conversation_id     TEXT      NOT NULL REFERENCES harness.conversations(id) ON DELETE CASCADE,
    title               TEXT      NOT NULL,
    description         TEXT,
    severity            TEXT      NOT NULL,
    status              TEXT      NOT NULL DEFAULT 'open',
    vulnerability_type  TEXT,
    target              TEXT,
    proof               TEXT,
    impact              TEXT,
    recommendation      TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS legacy_vulnerabilities_conversation_id_idx
    ON harness.legacy_vulnerabilities (conversation_id);
CREATE INDEX IF NOT EXISTS legacy_vulnerabilities_severity_idx
    ON harness.legacy_vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS legacy_vulnerabilities_status_idx
    ON harness.legacy_vulnerabilities (status);
CREATE INDEX IF NOT EXISTS legacy_vulnerabilities_created_at_idx
    ON harness.legacy_vulnerabilities (created_at DESC);
CREATE TABLE IF NOT EXISTS harness.batch_task_queues (
    id            TEXT      PRIMARY KEY,
    title         TEXT,
    status        TEXT      NOT NULL,
    current_index INT       NOT NULL DEFAULT 0,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at    TIMESTAMPTZ,
    completed_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS batch_task_queues_created_at_idx
    ON harness.batch_task_queues (created_at DESC);
CREATE INDEX IF NOT EXISTS batch_task_queues_title_idx
    ON harness.batch_task_queues (title);
CREATE TABLE IF NOT EXISTS harness.batch_tasks (
    id              TEXT      PRIMARY KEY,
    queue_id        TEXT      NOT NULL REFERENCES harness.batch_task_queues(id) ON DELETE CASCADE,
    message         TEXT      NOT NULL,
    conversation_id TEXT,
    status          TEXT      NOT NULL,
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    error           TEXT,
    result          TEXT
);
CREATE INDEX IF NOT EXISTS batch_tasks_queue_id_idx
    ON harness.batch_tasks (queue_id);
