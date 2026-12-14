-- Each operator's signed decision on a request that separates duties or needs
-- a quorum: one row per operator per request, each with its own envelope.
CREATE TABLE IF NOT EXISTS harness.approval_decisions (
    id          BIGSERIAL PRIMARY KEY,
    approval_id BIGINT NOT NULL REFERENCES harness.approval_requests(id) ON DELETE CASCADE,
    operator_id BIGINT NOT NULL REFERENCES harness.operators(id),
    key_id      TEXT NOT NULL,
    approved    BOOLEAN NOT NULL,
    note        TEXT NOT NULL DEFAULT '',
    signoff_id  BIGINT NOT NULL UNIQUE REFERENCES harness.signoffs(id),
    decided_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (approval_id, operator_id)
);
