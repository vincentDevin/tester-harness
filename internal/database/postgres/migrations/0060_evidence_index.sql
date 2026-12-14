-- The evidence index: what each stored blob is, and which rows cite it.
-- Backfilled from the address columns that predate it; size, type and flags
-- of those blobs were never recorded and stay NULL.
CREATE TABLE IF NOT EXISTS harness.evidence_blobs (
    sha256     TEXT PRIMARY KEY CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    bytes      BIGINT,
    media_type TEXT,
    truncated  BOOLEAN,
    redacted   BOOLEAN,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- basis: produced (the row made the blob), cited (the row names it as its
-- evidence), recency (linked only by time, the weakest tie).
CREATE TABLE IF NOT EXISTS harness.evidence_refs (
    id            BIGSERIAL PRIMARY KEY,
    sha256        TEXT   NOT NULL REFERENCES harness.evidence_blobs(sha256) ON DELETE CASCADE,
    engagement_id BIGINT NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind          TEXT   NOT NULL CHECK (kind IN ('tool_output', 'proof', 'report', 'payload', 'http_exchange', 'screenshot')),
    ref_table     TEXT   NOT NULL CHECK (ref_table IN ('tool_runs', 'exploit_attempts', 'payload_artifacts', 'engagements', 'vulnerabilities')),
    ref_id        TEXT   NOT NULL,
    basis         TEXT   NOT NULL DEFAULT 'produced' CHECK (basis IN ('produced', 'cited', 'recency')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (sha256, ref_table, ref_id, basis)
);
CREATE INDEX IF NOT EXISTS evidence_refs_engagement_idx ON harness.evidence_refs (engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS evidence_refs_ref_idx ON harness.evidence_refs (ref_table, ref_id);

-- Backfill. Addresses are "sha256:<hex>" or a bare digest; anything else is
-- skipped.
CREATE TEMP TABLE evidence_legacy ON COMMIT DROP AS
SELECT l.* FROM (
    SELECT regexp_replace(btrim(r.stdout_path), '^sha256:', '') AS sha256, r.engagement_id, 'tool_output' AS kind, 'tool_runs' AS ref_table, r.id::text AS ref_id, 'produced' AS basis
      FROM harness.tool_runs r WHERE r.stdout_path IS NOT NULL
    UNION ALL
    SELECT regexp_replace(btrim(r.stderr_path), '^sha256:', ''), r.engagement_id, 'tool_output', 'tool_runs', r.id::text, 'produced'
      FROM harness.tool_runs r WHERE r.stderr_path IS NOT NULL
    UNION ALL
    SELECT regexp_replace(btrim(r.stdout_path), '^sha256:', ''), r.engagement_id, 'tool_output', 'vulnerabilities', f::text, 'recency'
      FROM harness.tool_runs r, unnest(r.finding_ids) AS f WHERE r.stdout_path IS NOT NULL
    UNION ALL
    SELECT regexp_replace(btrim(a), '^sha256:', ''), x.engagement_id, 'proof', 'exploit_attempts', x.id::text, 'produced'
      FROM harness.exploit_attempts x, unnest(x.evidence_addresses) AS a
    UNION ALL
    SELECT btrim(p.artifact_sha256), p.engagement_id, 'payload', 'payload_artifacts', p.id::text, 'produced'
      FROM harness.payload_artifacts p WHERE p.artifact_sha256 IS NOT NULL
) l
JOIN harness.engagements e ON e.id = l.engagement_id
WHERE l.sha256 ~ '^[0-9a-f]{64}$';

INSERT INTO harness.evidence_blobs (sha256)
SELECT DISTINCT sha256 FROM evidence_legacy
ON CONFLICT (sha256) DO NOTHING;

INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis)
SELECT sha256, engagement_id, kind, ref_table, ref_id, basis FROM evidence_legacy
ON CONFLICT DO NOTHING;
