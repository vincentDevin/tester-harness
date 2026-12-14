-- Record which detection rule a verdict rests on and how it was reached: the
-- rule id and name the source reported, and the match basis (marker, technique
-- or time_and_host) the adjudicator used. All default to empty, so existing
-- rows and manual verdicts remain valid.
ALTER TABLE harness.detection_results
    ADD COLUMN IF NOT EXISTS rule_id     TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS rule_name   TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS match_basis TEXT NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_match_basis_valid') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_match_basis_valid
            CHECK (match_basis IN ('', 'marker', 'technique', 'time_and_host'));
    END IF;
END $$;
