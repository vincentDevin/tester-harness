-- Created-artifact ledger: every artifact the harness creates during an
-- engagement (accounts, tokens, uploaded files, VMs, beacon/persistence test
-- artifacts) is recorded with enough detail to remove and verify it. Engagement
-- close-out tears down outstanding entries and records the verified result.
CREATE TABLE IF NOT EXISTS harness.created_artifacts (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind          TEXT NOT NULL CHECK (kind IN ('account','token','uploaded_file','vm','persistence','beacon','other')),
    label         TEXT NOT NULL CHECK (length(btrim(label)) > 0),
    box           TEXT NOT NULL CHECK (length(btrim(box)) > 0),
    target        TEXT NOT NULL DEFAULT '',
    locator       TEXT NOT NULL DEFAULT '',
    teardown      TEXT NOT NULL CHECK (length(btrim(teardown)) > 0),
    verify        TEXT NOT NULL DEFAULT '',
    ref_kind      TEXT NOT NULL DEFAULT '',
    ref_id        BIGINT,
    status        TEXT NOT NULL DEFAULT 'outstanding' CHECK (status IN ('outstanding','torn_down')),
    note          TEXT NOT NULL DEFAULT '',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    torn_down_at  TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS created_artifacts_engagement_idx
    ON harness.created_artifacts (engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS created_artifacts_outstanding_idx
    ON harness.created_artifacts (engagement_id) WHERE status = 'outstanding';
CREATE UNIQUE INDEX IF NOT EXISTS created_artifacts_ref_idx
    ON harness.created_artifacts (ref_kind, ref_id) WHERE ref_kind <> '' AND ref_id IS NOT NULL;
