-- A technique observation is the one subject detection hangs off: any activity
-- that exercised an ATT&CK technique — an executed exploit attempt, a deployed
-- beacon/persistence test, or an attributed tool run. Verdicts attach to the
-- observation, and the coverage grid reads observations, so beacon tests and
-- tool runs become visible to adjudication and the grid, not only exploit
-- attempts.
CREATE TABLE IF NOT EXISTS harness.technique_observations (
    id                 BIGSERIAL PRIMARY KEY,
    engagement_id      BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    kind               TEXT        NOT NULL,
    ref_id             BIGINT      NOT NULL,
    attck_technique_id TEXT        NOT NULL DEFAULT '',
    asset              TEXT        NOT NULL DEFAULT '',
    marker             TEXT        NOT NULL DEFAULT '',
    vantage            TEXT        NOT NULL DEFAULT '',
    started_at         TIMESTAMPTZ NOT NULL,
    finished_at        TIMESTAMPTZ,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT technique_observations_kind_valid
        CHECK (kind IN ('exploit_attempt', 'beacon_test', 'tool_run')),
    CONSTRAINT technique_observations_subject_unique
        UNIQUE (kind, ref_id, attck_technique_id)
);
CREATE INDEX IF NOT EXISTS technique_observations_engagement_idx
    ON harness.technique_observations (engagement_id, started_at DESC);
CREATE INDEX IF NOT EXISTS technique_observations_technique_idx
    ON harness.technique_observations (engagement_id, attck_technique_id)
    WHERE attck_technique_id <> '';

-- Verdicts move onto the observation.
ALTER TABLE harness.detection_results
    ADD COLUMN IF NOT EXISTS observation_id BIGINT
        REFERENCES harness.technique_observations(id) ON DELETE CASCADE;

-- Back-fill: every existing verdict hung off an exploit attempt, so mint one
-- exploit_attempt observation per (attempt, technique) it referenced. The
-- GROUP BY collapses the per-source rows that share a subject, so the INSERT
-- has no in-statement duplicate of the unique key.
INSERT INTO harness.technique_observations
        (engagement_id, kind, ref_id, attck_technique_id, started_at, finished_at)
SELECT dr.engagement_id,
       'exploit_attempt',
       dr.exploit_attempt_id,
       COALESCE(dr.attck_technique_id, ''),
       min(dr.attempt_executed_at),
       min(dr.attempt_executed_at)
FROM harness.detection_results dr
WHERE dr.exploit_attempt_id IS NOT NULL
GROUP BY dr.engagement_id, dr.exploit_attempt_id, COALESCE(dr.attck_technique_id, '')
ON CONFLICT (kind, ref_id, attck_technique_id) DO NOTHING;

UPDATE harness.detection_results dr
SET observation_id = o.id
FROM harness.technique_observations o
WHERE o.kind = 'exploit_attempt'
  AND o.ref_id = dr.exploit_attempt_id
  AND o.attck_technique_id = COALESCE(dr.attck_technique_id, '')
  AND dr.observation_id IS NULL;

-- An exploit attempt is no longer the only subject.
ALTER TABLE harness.detection_results
    ALTER COLUMN exploit_attempt_id DROP NOT NULL;

-- Uniqueness and the primary lookup move to the observation.
DROP INDEX IF EXISTS harness.detection_results_attempt_source_uniq;
CREATE UNIQUE INDEX IF NOT EXISTS detection_results_observation_source_uniq
    ON harness.detection_results (observation_id, source);
CREATE INDEX IF NOT EXISTS detection_results_observation_idx
    ON harness.detection_results (observation_id);

-- Every verdict now hangs off an observation (all existing rows were back-filled).
ALTER TABLE harness.detection_results
    ALTER COLUMN observation_id SET NOT NULL;
