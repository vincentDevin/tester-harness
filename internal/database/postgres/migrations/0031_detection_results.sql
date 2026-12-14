CREATE TABLE IF NOT EXISTS harness.detection_results (
    id            BIGSERIAL PRIMARY KEY,
    engagement_id BIGINT      NOT NULL REFERENCES harness.engagements(id) ON DELETE CASCADE,
    exploit_attempt_id BIGINT NOT NULL REFERENCES harness.exploit_attempts(id) ON DELETE CASCADE,
    attempt_executed_at TIMESTAMPTZ NOT NULL,
    attck_technique_id TEXT,
    source         TEXT        NOT NULL,
    source_version TEXT        NOT NULL DEFAULT '',
    verdict        TEXT        NOT NULL DEFAULT 'unknown',
    query_window_from TIMESTAMPTZ,
    query_window_to   TIMESTAMPTZ,
    query_status      TEXT      NOT NULL DEFAULT 'error',
    query_error       TEXT      NOT NULL DEFAULT '',
    alert_ref      TEXT        NOT NULL DEFAULT '',
    alert_severity TEXT        NOT NULL DEFAULT '',
    alert_count    INTEGER     NOT NULL DEFAULT 0,
    observed_at    TIMESTAMPTZ,
    detection_latency_ms BIGINT
        GENERATED ALWAYS AS (
            CASE WHEN observed_at IS NULL THEN NULL
                 ELSE (EXTRACT(EPOCH FROM (observed_at - attempt_executed_at)) * 1000)::BIGINT
            END
        ) STORED,
    evidence_addresses TEXT[]  NOT NULL DEFAULT '{}',
    adjudicated_by TEXT        NOT NULL DEFAULT '',
    notes          TEXT        NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_verdict_valid') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_verdict_valid
            CHECK (verdict IN ('detected', 'missed', 'partial', 'unknown'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_query_status_valid') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_query_status_valid
            CHECK (query_status IN ('answered', 'unreachable', 'error'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_missed_requires_answer') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_missed_requires_answer
            CHECK (
                verdict <> 'missed'
                OR (
                    query_status = 'answered'
                    AND query_window_from IS NOT NULL
                    AND query_window_to IS NOT NULL
                    AND query_window_from <= attempt_executed_at
                    AND query_window_to   >= attempt_executed_at
                )
            );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_detected_cites_alert') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_detected_cites_alert
            CHECK (verdict <> 'detected' OR length(btrim(alert_ref)) > 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_window_is_whole') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_window_is_whole
            CHECK (
                (query_window_from IS NULL AND query_window_to IS NULL)
                OR (query_window_from IS NOT NULL AND query_window_to IS NOT NULL
                    AND query_window_to >= query_window_from)
            );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_unanswered_has_no_alerts') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_unanswered_has_no_alerts
            CHECK (
                query_status = 'answered'
                OR (alert_count = 0 AND length(btrim(alert_ref)) = 0 AND observed_at IS NULL)
            );
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_source_present') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_source_present
            CHECK (length(btrim(source)) > 0);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'detection_results_alert_count_sane') THEN
        ALTER TABLE harness.detection_results
            ADD CONSTRAINT detection_results_alert_count_sane
            CHECK (alert_count >= 0);
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS detection_results_engagement_idx
    ON harness.detection_results (engagement_id, created_at DESC);
CREATE INDEX IF NOT EXISTS detection_results_attempt_idx
    ON harness.detection_results (exploit_attempt_id);
CREATE INDEX IF NOT EXISTS detection_results_technique_idx
    ON harness.detection_results (engagement_id, attck_technique_id)
    WHERE attck_technique_id IS NOT NULL;
