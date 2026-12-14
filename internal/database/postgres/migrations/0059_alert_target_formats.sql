-- Alert targets take one of the formats the dispatcher implements, and
-- nothing else. Rows written before this keep the behaviour they had: the
-- dispatcher matched discord and cef case-insensitively and sent anything
-- else as generic JSON.
ALTER TABLE harness.alert_webhooks DROP CONSTRAINT IF EXISTS alert_webhooks_format_check;

UPDATE harness.alert_webhooks
   SET format = CASE WHEN lower(btrim(format)) IN ('discord', 'cef') THEN lower(btrim(format)) ELSE 'generic' END
 WHERE format NOT IN ('generic', 'discord', 'cef');

-- udp:// and tcp:// were never delivered: the dispatcher sends syslog only for
-- the syslog schemes, and POSTed these as HTTP, which failed. They name the
-- syslog collector the target was approved for.
UPDATE harness.alert_webhooks SET url = 'syslog+udp://' || substr(btrim(url), 7) WHERE btrim(url) ILIKE 'udp://%';
UPDATE harness.alert_webhooks SET url = 'syslog+tcp://' || substr(btrim(url), 7) WHERE btrim(url) ILIKE 'tcp://%';

ALTER TABLE harness.alert_webhooks
    ADD CONSTRAINT alert_webhooks_format_check CHECK (format IN ('generic', 'discord', 'cef'));
