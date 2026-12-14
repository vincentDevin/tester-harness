ALTER TABLE harness.alert_webhooks
    ADD COLUMN IF NOT EXISTS discord_username   TEXT,
    ADD COLUMN IF NOT EXISTS discord_avatar_url TEXT;
