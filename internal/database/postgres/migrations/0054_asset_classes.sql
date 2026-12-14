-- Operator-declared asset classes: how critical an asset is and what data it
-- holds, as a rule matched against an address. engagement_id set: that
-- engagement only; target_id set: every engagement on the target. created_by
-- is 'operator' or 'roe:<id>' for classes a signed RoE installed.
CREATE TABLE IF NOT EXISTS harness.asset_classes (
    id                     BIGSERIAL PRIMARY KEY,
    engagement_id          BIGINT REFERENCES harness.engagements(id) ON DELETE CASCADE,
    target_id              UUID REFERENCES harness.targets(id) ON DELETE CASCADE,
    match                  JSONB NOT NULL,
    criticality            TEXT NOT NULL CHECK (criticality IN ('crown_jewel', 'high', 'normal', 'low')),
    data_classes           TEXT[] NOT NULL DEFAULT '{}',
    availability_sensitive BOOLEAN NOT NULL DEFAULT false,
    note                   TEXT NOT NULL DEFAULT '',
    created_by             TEXT NOT NULL,
    created_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at             TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK ((engagement_id IS NULL) <> (target_id IS NULL))
);
CREATE INDEX IF NOT EXISTS asset_classes_engagement_idx ON harness.asset_classes (engagement_id) WHERE engagement_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS asset_classes_target_idx ON harness.asset_classes (target_id) WHERE target_id IS NOT NULL;
