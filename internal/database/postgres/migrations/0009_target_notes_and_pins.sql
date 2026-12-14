CREATE TABLE IF NOT EXISTS harness.target_notes (
    id          BIGSERIAL PRIMARY KEY,
    target_id   UUID NOT NULL REFERENCES harness.targets(id) ON DELETE CASCADE,
    title       TEXT,
    body        TEXT NOT NULL,
    pinned      BOOLEAN NOT NULL DEFAULT false,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS target_notes_target_idx
    ON harness.target_notes (target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS target_notes_pinned_idx
    ON harness.target_notes (target_id)
    WHERE pinned = true;
CREATE TABLE IF NOT EXISTS harness.engagement_context_pins (
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id)      ON DELETE CASCADE,
    finding_id    BIGINT      NOT NULL REFERENCES harness.vulnerabilities(id)  ON DELETE CASCADE,
    pinned_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (engagement_id, finding_id)
);
CREATE INDEX IF NOT EXISTS engagement_context_pins_finding_idx
    ON harness.engagement_context_pins (finding_id);
