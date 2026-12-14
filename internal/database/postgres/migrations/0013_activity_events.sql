CREATE TABLE IF NOT EXISTS harness.activity_events (
    id            BIGSERIAL PRIMARY KEY,
    event_id      TEXT,
    event_type    TEXT NOT NULL,
    source        TEXT NOT NULL,
    engagement_id BIGINT REFERENCES harness.engagements(id) ON DELETE SET NULL,
    target_id     UUID   REFERENCES harness.targets(id)     ON DELETE SET NULL,
    tool_name     TEXT,
    status        TEXT,
    title         TEXT,
    severity      TEXT,
    duration_ms   BIGINT,
    payload       JSONB NOT NULL DEFAULT '{}',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS activity_events_target_idx
    ON harness.activity_events (target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS activity_events_engagement_idx
    ON harness.activity_events (engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS activity_events_type_idx
    ON harness.activity_events (event_type);
CREATE INDEX IF NOT EXISTS activity_events_source_idx
    ON harness.activity_events (source);
CREATE INDEX IF NOT EXISTS activity_events_created_idx
    ON harness.activity_events (created_at DESC);
