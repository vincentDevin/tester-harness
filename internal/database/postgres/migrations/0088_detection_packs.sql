-- An imported detection-rule corpus: a pack (its identity, licence, source and
-- the counts from the import) and its rules (format-agnostic, ATT&CK-indexed).
-- Rule bodies are third-party content and live only in the database, never in
-- the repository.
CREATE TABLE IF NOT EXISTS harness.detection_packs (
    id             BIGSERIAL PRIMARY KEY,
    name           TEXT        NOT NULL,
    version        TEXT        NOT NULL DEFAULT '',
    license        TEXT        NOT NULL DEFAULT '',
    source         TEXT        NOT NULL DEFAULT '',
    archive_sha256 TEXT        NOT NULL,
    attck_version  TEXT        NOT NULL DEFAULT '',
    rule_count     INTEGER     NOT NULL DEFAULT 0,
    skipped_count  INTEGER     NOT NULL DEFAULT 0,
    imported_by    TEXT        NOT NULL DEFAULT '',
    imported_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT detection_packs_name_present CHECK (length(btrim(name)) > 0),
    CONSTRAINT detection_packs_counts_sane  CHECK (rule_count >= 0 AND skipped_count >= 0)
);

CREATE TABLE IF NOT EXISTS harness.detection_rules (
    id                 BIGSERIAL PRIMARY KEY,
    pack_id            BIGINT  NOT NULL REFERENCES harness.detection_packs(id) ON DELETE CASCADE,
    rule_uid           TEXT    NOT NULL,
    format             TEXT    NOT NULL,
    title              TEXT    NOT NULL DEFAULT '',
    level              TEXT    NOT NULL DEFAULT '',
    status             TEXT    NOT NULL DEFAULT '',
    logsource          JSONB   NOT NULL DEFAULT '{}'::jsonb,
    techniques         TEXT[]  NOT NULL DEFAULT '{}',
    unknown_techniques TEXT[]  NOT NULL DEFAULT '{}',
    body               TEXT    NOT NULL DEFAULT '',
    body_sha256        TEXT    NOT NULL DEFAULT '',
    path               TEXT    NOT NULL DEFAULT '',
    evaluable          BOOLEAN NOT NULL DEFAULT false,
    parse_note         TEXT    NOT NULL DEFAULT '',
    CONSTRAINT detection_rules_format_valid
        CHECK (format IN ('sigma', 'suricata', 'yara', 'kql', 'zeek')),
    CONSTRAINT detection_rules_uid_present CHECK (length(btrim(rule_uid)) > 0),
    UNIQUE (pack_id, format, rule_uid)
);

CREATE INDEX IF NOT EXISTS detection_rules_pack_idx
    ON harness.detection_rules (pack_id);
CREATE INDEX IF NOT EXISTS detection_rules_format_idx
    ON harness.detection_rules (format);
CREATE INDEX IF NOT EXISTS detection_rules_techniques_idx
    ON harness.detection_rules USING GIN (techniques);
