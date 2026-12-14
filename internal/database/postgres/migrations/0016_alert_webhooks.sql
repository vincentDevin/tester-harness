CREATE TABLE IF NOT EXISTS harness.alert_webhooks (
    id           TEXT PRIMARY KEY,
    name         TEXT NOT NULL,
    url          TEXT NOT NULL,
    format       TEXT NOT NULL DEFAULT 'generic',
    enabled      BOOLEAN NOT NULL DEFAULT TRUE,
    event_types  TEXT[] NOT NULL DEFAULT '{}',
    min_severity TEXT NOT NULL DEFAULT 'high',
    secret       TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_status  TEXT,
    last_sent_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS alert_webhooks_enabled_idx
    ON harness.alert_webhooks (created_at DESC) WHERE enabled;
