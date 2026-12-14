CREATE TABLE IF NOT EXISTS harness.sandbox_hosts (
    name           TEXT PRIMARY KEY,
    endpoint       TEXT    NOT NULL DEFAULT '',
    max_sandboxes  INT     NOT NULL DEFAULT 4 CHECK (max_sandboxes >= 0),
    vlan           INT     NOT NULL DEFAULT 0,
    enabled        BOOLEAN NOT NULL DEFAULT TRUE,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO harness.sandbox_hosts (name, endpoint, max_sandboxes, vlan, enabled)
VALUES ('local', '', 4, 40, TRUE)
ON CONFLICT (name) DO NOTHING;
