CREATE TABLE IF NOT EXISTS harness.backend_secret_events (
    id          BIGSERIAL PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    backend     TEXT NOT NULL,
    action      TEXT NOT NULL CHECK (action IN ('rotate', 'test')),
    actor       TEXT NOT NULL,
    result      TEXT NOT NULL CHECK (result IN ('success', 'failure')),
    error_msg   TEXT,
    metadata    JSONB
);
CREATE INDEX IF NOT EXISTS backend_secret_events_backend_idx
    ON harness.backend_secret_events (backend, occurred_at DESC);
CREATE TABLE IF NOT EXISTS harness.backend_health (
    backend          TEXT PRIMARY KEY,
    last_success_at  TIMESTAMPTZ,
    last_error_at    TIMESTAMPTZ,
    last_error_code  INT,
    last_error_msg   TEXT,
    last_rotation_at TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
