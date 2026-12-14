CREATE TABLE IF NOT EXISTS harness.approval_requests (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    tool_name     TEXT        NOT NULL,
    args          JSONB       NOT NULL DEFAULT '{}'::jsonb,
    reason        TEXT        NOT NULL,
    status        TEXT        NOT NULL DEFAULT 'pending',
    decided_by    TEXT,
    decision_note TEXT,
    requested_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    decided_at    TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ NOT NULL
);
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'approval_requests_status_check'
    ) THEN
        ALTER TABLE harness.approval_requests
            ADD CONSTRAINT approval_requests_status_check
            CHECK (status IN ('pending', 'approved', 'denied', 'expired'));
    END IF;
END $$;
DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'approval_requests_decision_complete'
    ) THEN
        ALTER TABLE harness.approval_requests
            ADD CONSTRAINT approval_requests_decision_complete
            CHECK (
                (status = 'pending'  AND decided_at IS NULL) OR
                (status = 'expired') OR
                (status IN ('approved', 'denied') AND decided_at IS NOT NULL)
            );
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS approval_requests_pending_idx
    ON harness.approval_requests (status, requested_at DESC)
    WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS approval_requests_engagement_idx
    ON harness.approval_requests (engagement_id, requested_at DESC);
