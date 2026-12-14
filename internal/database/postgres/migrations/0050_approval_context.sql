-- What an approval request was held by and under: the gate rule that asked,
-- the client session that was held, and the Rules of Engagement in force (and
-- the operator signature that put them in force) when it asked.
ALTER TABLE harness.approval_requests
    ADD COLUMN IF NOT EXISTS rule       TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS conn_id    TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS roe_id     BIGINT REFERENCES harness.roe_documents(id) ON DELETE SET NULL,
    ADD COLUMN IF NOT EXISTS signoff_id BIGINT REFERENCES harness.signoffs(id);
