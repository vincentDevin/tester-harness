-- Per-format settings of an alert target: the chat a telegram target posts to,
-- and the lowest priority a finding_priority alert is sent for. The format
-- list grows with the two chat formats the dispatcher now implements.
ALTER TABLE harness.alert_webhooks ADD COLUMN IF NOT EXISTS options JSONB NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE harness.alert_webhooks DROP CONSTRAINT IF EXISTS alert_webhooks_format_check;
ALTER TABLE harness.alert_webhooks
    ADD CONSTRAINT alert_webhooks_format_check CHECK (format IN ('generic', 'discord', 'cef', 'slack', 'telegram'));
