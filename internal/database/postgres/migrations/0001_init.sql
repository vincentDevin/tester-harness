CREATE TABLE IF NOT EXISTS harness.knowledge_docs (
    id            BIGSERIAL PRIMARY KEY,
    category      TEXT      NOT NULL,
    path          TEXT      NOT NULL UNIQUE,
    content       TEXT      NOT NULL,
    content_hash  TEXT      NOT NULL,
    embedding     vector(768),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS knowledge_docs_category_idx
    ON harness.knowledge_docs (category);
CREATE INDEX IF NOT EXISTS knowledge_docs_embedding_hnsw_idx
    ON harness.knowledge_docs USING hnsw (embedding vector_cosine_ops);
CREATE TABLE IF NOT EXISTS harness.objectives (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT,
    title         TEXT      NOT NULL,
    phase         TEXT      NOT NULL,
    status        TEXT      NOT NULL DEFAULT 'pending',
    depends_on    BIGINT[]  NOT NULL DEFAULT '{}',
    notes         TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS objectives_engagement_status_idx
    ON harness.objectives (engagement_id, status);
CREATE INDEX IF NOT EXISTS objectives_phase_idx
    ON harness.objectives (phase);
CREATE TABLE IF NOT EXISTS harness.engagements (
    id              BIGSERIAL PRIMARY KEY,
    name            TEXT      NOT NULL,
    target          TEXT      NOT NULL,
    target_version  TEXT,
    scope           JSONB,
    role_id         TEXT,
    status          TEXT      NOT NULL DEFAULT 'in_progress',
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ,
    notes           TEXT
);
CREATE INDEX IF NOT EXISTS engagements_target_started_idx
    ON harness.engagements (target, started_at DESC);
CREATE INDEX IF NOT EXISTS engagements_status_idx
    ON harness.engagements (status);
ALTER TABLE harness.objectives
    ADD CONSTRAINT objectives_engagement_fk
    FOREIGN KEY (engagement_id)
    REFERENCES harness.engagements(id)
    ON DELETE SET NULL;
CREATE TABLE IF NOT EXISTS harness.vulnerabilities (
    id              BIGSERIAL PRIMARY KEY,
    engagement_id   BIGINT REFERENCES harness.engagements(id) ON DELETE CASCADE,
    fingerprint     TEXT      NOT NULL,
    title           TEXT      NOT NULL,
    severity        TEXT      NOT NULL,
    cwe             TEXT,
    evidence        JSONB,
    confirmations   JSONB,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS vulnerabilities_fingerprint_idx
    ON harness.vulnerabilities (fingerprint);
CREATE INDEX IF NOT EXISTS vulnerabilities_engagement_idx
    ON harness.vulnerabilities (engagement_id);
CREATE INDEX IF NOT EXISTS vulnerabilities_severity_idx
    ON harness.vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS vulnerabilities_evidence_gin
    ON harness.vulnerabilities USING gin (evidence);
CREATE TABLE IF NOT EXISTS harness.kill_chain_edges (
    id               BIGSERIAL PRIMARY KEY,
    engagement_id    BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    from_finding_id  BIGINT NOT NULL REFERENCES harness.vulnerabilities(id),
    to_finding_id    BIGINT NOT NULL REFERENCES harness.vulnerabilities(id),
    relation         TEXT   NOT NULL,
    notes            TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS kill_chain_edges_engagement_idx
    ON harness.kill_chain_edges (engagement_id);
CREATE INDEX IF NOT EXISTS kill_chain_edges_from_idx
    ON harness.kill_chain_edges (from_finding_id);
CREATE TABLE IF NOT EXISTS harness.tool_runs (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    tool_name     TEXT      NOT NULL,
    args          JSONB     NOT NULL,
    stdout_path   TEXT,
    stderr_path   TEXT,
    exit_code     INTEGER,
    duration_ms   INTEGER,
    finding_ids   BIGINT[]  NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS tool_runs_engagement_created_idx
    ON harness.tool_runs (engagement_id, created_at);
CREATE INDEX IF NOT EXISTS tool_runs_args_gin
    ON harness.tool_runs USING gin (args);
CREATE TABLE IF NOT EXISTS harness.traces (
    id              BIGSERIAL PRIMARY KEY,
    conversation_id TEXT,
    engagement_id   BIGINT REFERENCES harness.engagements(id),
    iteration       INTEGER NOT NULL,
    span_kind       TEXT    NOT NULL,
    name            TEXT,
    duration_ms     INTEGER,
    input_tokens   INTEGER,
    output_tokens  INTEGER,
    payload         JSONB,
    started_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS traces_conversation_started_idx
    ON harness.traces (conversation_id, started_at);
CREATE INDEX IF NOT EXISTS traces_engagement_idx
    ON harness.traces (engagement_id);
