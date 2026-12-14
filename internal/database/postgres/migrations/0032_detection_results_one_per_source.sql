CREATE UNIQUE INDEX IF NOT EXISTS detection_results_attempt_source_uniq
    ON harness.detection_results (exploit_attempt_id, source);
