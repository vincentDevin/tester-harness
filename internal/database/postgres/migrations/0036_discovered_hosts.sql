CREATE TABLE IF NOT EXISTS harness.discovered_hosts (
    id            BIGSERIAL   PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    address       TEXT        NOT NULL,
    hostname      TEXT        NOT NULL DEFAULT '',
    first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    source        TEXT        NOT NULL DEFAULT '',
    UNIQUE (engagement_id, address)
);
CREATE TABLE IF NOT EXISTS harness.discovered_services (
    id            BIGSERIAL   PRIMARY KEY,
    host_id       BIGINT      NOT NULL REFERENCES harness.discovered_hosts(id) ON DELETE CASCADE,
    port          INT         NOT NULL,
    proto         TEXT        NOT NULL DEFAULT 'tcp',
    service       TEXT        NOT NULL DEFAULT '',
    version       TEXT        NOT NULL DEFAULT '',
    banner        TEXT        NOT NULL DEFAULT '',
    last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (host_id, port, proto)
);
CREATE INDEX IF NOT EXISTS discovered_hosts_engagement_idx
    ON harness.discovered_hosts (engagement_id, last_seen DESC);
CREATE INDEX IF NOT EXISTS discovered_services_host_idx
    ON harness.discovered_services (host_id);
