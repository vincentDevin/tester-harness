-- The outcome ledger carries the engagement's mitigation counts, so a closed
-- engagement's loop evidence (candidate, validated, rejected) is recorded with
-- its other facts. NULL means none was proposed; a recompute refreshes it.
ALTER TABLE harness.engagement_outcomes
    ADD COLUMN IF NOT EXISTS mitigations JSONB;
