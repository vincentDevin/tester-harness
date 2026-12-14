-- One finding per (engagement, fingerprint). Recording the same weakness
-- twice used to add a second row, which multiplied retest comparisons and
-- split a finding's history. Duplicates are merged into the oldest row: every
-- reference to a duplicate is moved to it, its confirmations are appended,
-- and the duplicate is removed. Then the pair is made unique.
CREATE TEMP TABLE finding_dups ON COMMIT DROP AS
SELECT v.id AS dup, s.survivor
  FROM harness.vulnerabilities v
  JOIN (SELECT engagement_id, fingerprint, min(id) AS survivor
          FROM harness.vulnerabilities GROUP BY engagement_id, fingerprint HAVING count(*) > 1) s
    ON s.engagement_id = v.engagement_id AND s.fingerprint = v.fingerprint
 WHERE v.id <> s.survivor;

UPDATE harness.kill_chain_edges e SET from_finding_id = d.survivor FROM finding_dups d WHERE e.from_finding_id = d.dup;
UPDATE harness.kill_chain_edges e SET to_finding_id = d.survivor FROM finding_dups d WHERE e.to_finding_id = d.dup;
DELETE FROM harness.kill_chain_edges WHERE from_finding_id = to_finding_id;

UPDATE harness.exploit_attempts a SET finding_id = d.survivor FROM finding_dups d WHERE a.finding_id = d.dup;
UPDATE harness.finding_events ev SET finding_id = d.survivor FROM finding_dups d WHERE ev.finding_id = d.dup;
-- A duplicate's priority decisions describe the same weakness; the survivor's own stand.
DELETE FROM harness.finding_priority fp USING finding_dups d WHERE fp.finding_id = d.dup;

UPDATE harness.tool_runs r
   SET finding_ids = ARRAY(SELECT DISTINCT COALESCE(d.survivor, f)
                             FROM unnest(r.finding_ids) AS f LEFT JOIN finding_dups d ON d.dup = f
                            ORDER BY 1)
 WHERE r.finding_ids && ARRAY(SELECT dup FROM finding_dups);

INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis, created_at)
SELECT r.sha256, r.engagement_id, r.kind, r.ref_table, d.survivor::text, r.basis, r.created_at
  FROM harness.evidence_refs r JOIN finding_dups d ON r.ref_table = 'vulnerabilities' AND r.ref_id = d.dup::text
ON CONFLICT DO NOTHING;
DELETE FROM harness.evidence_refs r USING finding_dups d WHERE r.ref_table = 'vulnerabilities' AND r.ref_id = d.dup::text;

UPDATE harness.vulnerabilities s
   SET confirmations = COALESCE(s.confirmations, '[]'::jsonb) || m.extra
  FROM (SELECT d.survivor, jsonb_agg(c ORDER BY v.id) AS extra
          FROM finding_dups d
          JOIN harness.vulnerabilities v ON v.id = d.dup
          CROSS JOIN LATERAL jsonb_array_elements(COALESCE(v.confirmations, '[]'::jsonb)) AS c
         GROUP BY d.survivor) m
 WHERE s.id = m.survivor;

DELETE FROM harness.vulnerabilities v USING finding_dups d WHERE v.id = d.dup;

CREATE UNIQUE INDEX IF NOT EXISTS vulnerabilities_engagement_fingerprint_key
    ON harness.vulnerabilities (engagement_id, fingerprint);

-- Re-recording a finding, and a dismissal carried over from an earlier
-- engagement, go on its history too.
ALTER TABLE harness.finding_events DROP CONSTRAINT IF EXISTS finding_events_kind_check;
ALTER TABLE harness.finding_events ADD CONSTRAINT finding_events_kind_check
    CHECK (kind IN ('status_changed', 'regression', 'proof_held', 're_recorded', 'inherited'));
ALTER TABLE harness.finding_events DROP CONSTRAINT IF EXISTS finding_events_actor_kind_check;
ALTER TABLE harness.finding_events ADD CONSTRAINT finding_events_actor_kind_check
    CHECK (actor_kind IN ('operator', 'exploit', 'retest', 'record'));
