DROP TABLE IF EXISTS harness.knowledge_docs CASCADE;
CREATE TABLE IF NOT EXISTS harness.knowledge_items (
    id            TEXT      PRIMARY KEY,
    category      TEXT      NOT NULL,
    title         TEXT      NOT NULL,
    file_path     TEXT      NOT NULL,
    content       TEXT      NOT NULL,
    content_hash  TEXT      NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS knowledge_items_category_idx
    ON harness.knowledge_items (category);
CREATE INDEX IF NOT EXISTS knowledge_items_file_path_idx
    ON harness.knowledge_items (file_path);
CREATE TABLE IF NOT EXISTS harness.knowledge_chunks (
    id            TEXT      PRIMARY KEY,
    item_id       TEXT      NOT NULL REFERENCES harness.knowledge_items(id) ON DELETE CASCADE,
    chunk_index   INT       NOT NULL,
    chunk_text    TEXT      NOT NULL,
    embedding     vector(768),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS knowledge_chunks_item_idx
    ON harness.knowledge_chunks (item_id, chunk_index);
CREATE INDEX IF NOT EXISTS knowledge_chunks_embedding_hnsw_idx
    ON harness.knowledge_chunks USING hnsw (embedding vector_cosine_ops);
CREATE TABLE IF NOT EXISTS harness.knowledge_retrieval_logs (
    id              TEXT      PRIMARY KEY,
    conversation_id TEXT,
    message_id      TEXT,
    query           TEXT      NOT NULL,
    risk_type       TEXT,
    retrieved_items TEXT[]    NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS knowledge_retrieval_logs_conversation_idx
    ON harness.knowledge_retrieval_logs (conversation_id);
CREATE INDEX IF NOT EXISTS knowledge_retrieval_logs_message_idx
    ON harness.knowledge_retrieval_logs (message_id);
CREATE INDEX IF NOT EXISTS knowledge_retrieval_logs_created_at_idx
    ON harness.knowledge_retrieval_logs (created_at DESC);
