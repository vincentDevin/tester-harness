-- The tickets findings were filed as: at most one per finding per tracker,
-- with the tracker's reference to it and who filed it.
CREATE TABLE IF NOT EXISTS harness.finding_tickets (
    finding_id  BIGINT      NOT NULL REFERENCES harness.vulnerabilities(id) ON DELETE CASCADE,
    tracker     TEXT        NOT NULL CHECK (btrim(tracker) <> ''),
    external_id TEXT        NOT NULL CHECK (btrim(external_id) <> ''),
    url         TEXT        NOT NULL DEFAULT '',
    created_by  TEXT        NOT NULL CHECK (btrim(created_by) <> ''),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (finding_id, tracker)
);
