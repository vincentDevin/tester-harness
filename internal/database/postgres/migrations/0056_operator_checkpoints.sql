-- An agent's question or checkpoint to the operator, mid-engagement. Written
-- once and answered (or withdrawn) once: the snapshot the operator answers is
-- exactly what the agent showed. A blocking one holds the engagement until it
-- is answered or withdrawn.
CREATE TABLE IF NOT EXISTS harness.operator_checkpoints (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    conn_id       TEXT NOT NULL DEFAULT '',
    kind          TEXT NOT NULL CHECK (kind IN ('question', 'checkpoint')),
    blocking      BOOLEAN NOT NULL DEFAULT false,
    title         TEXT NOT NULL,
    question      TEXT NOT NULL,
    context       JSONB NOT NULL DEFAULT '{}',
    options       JSONB NOT NULL DEFAULT '[]',
    status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'answered', 'withdrawn')),
    answer        TEXT NOT NULL DEFAULT '',
    answer_choice TEXT NOT NULL DEFAULT '',
    answered_by   TEXT NOT NULL DEFAULT '',
    signoff_id    BIGINT UNIQUE REFERENCES harness.signoffs(id),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    answered_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS operator_checkpoints_engagement_idx ON harness.operator_checkpoints (engagement_id, status);
CREATE INDEX IF NOT EXISTS operator_checkpoints_blocking_idx ON harness.operator_checkpoints (engagement_id)
    WHERE blocking AND status = 'open';
