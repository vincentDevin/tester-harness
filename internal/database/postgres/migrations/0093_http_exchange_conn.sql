-- The connection an exchange rode on, so the exchanges of one HTTP/2
-- connection can be shown and exported together, in stream order, without
-- opening every exchange's evidence document. Empty for HTTP/1 and for
-- exchanges indexed before this column existed.
ALTER TABLE harness.http_exchanges ADD COLUMN IF NOT EXISTS conn_id TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS http_exchanges_conn_idx
    ON harness.http_exchanges (engagement_id, conn_id, started_at) WHERE conn_id <> '';
