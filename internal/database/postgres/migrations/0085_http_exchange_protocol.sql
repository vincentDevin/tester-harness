-- What an exchange's client spoke (HTTP/1.1 or HTTP/2.0; empty for one
-- passed through, or recorded before this), and the gRPC status a gRPC
-- call ended with, as the target sent it.
ALTER TABLE harness.http_exchanges
    ADD COLUMN IF NOT EXISTS protocol    TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS grpc_status INTEGER;
