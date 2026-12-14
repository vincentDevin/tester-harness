package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"tester-harness/internal/mitigation"

	"github.com/jackc/pgx/v5"
)

// ErrMitigationNotGoverned is returned when a caller tries to set a gate or a
// status directly: only the recorded facts may move a mitigation.
var ErrMitigationNotGoverned = errors.New("mitigation gates are governed by recorded facts, not written by hand")

// Mitigations stores candidate mitigations and re-derives their gates from the
// engagement's recorded adjudications and retests.
type Mitigations struct{ pool *Pool }

// NewMitigations returns the store over pool, or nil without one.
func NewMitigations(pool *Pool) *Mitigations {
	if pool == nil {
		return nil
	}
	return &Mitigations{pool: pool}
}

// MitigationFilter selects stored mitigations; an empty field does not filter.
type MitigationFilter struct {
	EngagementID int64
	FindingID    int64
	Status       string
	Limit        int
}

const mitigationColumns = `id, engagement_id, finding_id, cve_id, kind, COALESCE(detection_rule_id, 0),
	remediation_text, provenance, gate1, gate2, status, created_at, updated_at`

// Propose generates a candidate mitigation for a finding from recorded data and
// evaluates its gates. Generation is deterministic: the detection half is the
// finding's most recent validated generated rule, the remediation half a
// template keyed on the finding's weakness class. An existing candidate for the
// same finding, kind and rule is returned and re-evaluated, never duplicated.
func (s *Mitigations) Propose(ctx context.Context, findingID int64) (mitigation.Mitigation, error) {
	if s == nil {
		return mitigation.Mitigation{}, errors.New("mitigations store: postgres not configured")
	}
	if findingID <= 0 {
		return mitigation.Mitigation{}, errors.New("finding id is required")
	}
	subject, err := s.subject(ctx, findingID)
	if err != nil {
		return mitigation.Mitigation{}, err
	}
	ruleID, err := s.validatedRule(ctx, subject.EngagementID, subject.FindingID, subject.ATTCKTechnique)
	if err != nil {
		return mitigation.Mitigation{}, err
	}
	text, template := mitigation.Remediation(subject)
	kind := mitigation.KindRemediation
	if ruleID != 0 {
		kind = mitigation.KindBoth
	}
	provenance, err := json.Marshal(map[string]any{
		"finding_id":     subject.FindingID,
		"class":          subject.Class,
		"cwe":            subject.CWE,
		"cve_id":         subject.CVE,
		"attck":          subject.ATTCKTechnique,
		"template":       template,
		"recommendation": subject.Remediation,
	})
	if err != nil {
		return mitigation.Mitigation{}, fmt.Errorf("encode mitigation provenance: %w", err)
	}

	var id int64
	err = s.pool.QueryRow(ctx, `
		INSERT INTO harness.mitigations
			(engagement_id, finding_id, cve_id, kind, detection_rule_id, remediation_text,
			 provenance, gate1, gate2, status)
		VALUES ($1, $2, $3, $4, NULLIF($5::bigint, 0), $6, $7, '{}'::jsonb, '{}'::jsonb, $8)
		ON CONFLICT (finding_id, kind, COALESCE(detection_rule_id, 0)) DO UPDATE
			SET updated_at = now()
		RETURNING id`,
		subject.EngagementID, subject.FindingID, subject.CVE, kind, ruleID, text, provenance,
		mitigation.StatusCandidate,
	).Scan(&id)
	if err != nil {
		return mitigation.Mitigation{}, fmt.Errorf("write mitigation for finding %d: %w", findingID, err)
	}
	return s.Evaluate(ctx, id)
}

// Evaluate re-derives a mitigation's gates from the engagement's latest
// adjudication of the finding's technique and the latest finished retest of the
// finding, and persists any change. It is idempotent.
func (s *Mitigations) Evaluate(ctx context.Context, id int64) (mitigation.Mitigation, error) {
	if s == nil {
		return mitigation.Mitigation{}, errors.New("mitigations store: postgres not configured")
	}
	m, err := s.Get(ctx, id)
	if err != nil {
		return mitigation.Mitigation{}, err
	}
	gate1, err := s.detectionGate(ctx, m)
	if err != nil {
		return mitigation.Mitigation{}, err
	}
	gate2, err := s.remediationGate(ctx, m)
	if err != nil {
		return mitigation.Mitigation{}, err
	}
	status := mitigation.Status(gate1, gate2)
	g1, err := json.Marshal(gate1)
	if err != nil {
		return mitigation.Mitigation{}, fmt.Errorf("encode mitigation %d gate1: %w", id, err)
	}
	g2, err := json.Marshal(gate2)
	if err != nil {
		return mitigation.Mitigation{}, fmt.Errorf("encode mitigation %d gate2: %w", id, err)
	}
	if err := s.pool.QueryRow(ctx, `
		UPDATE harness.mitigations
		SET gate1 = $2, gate2 = $3, status = $4, updated_at = now()
		WHERE id = $1
		RETURNING `+mitigationColumns,
		id, g1, g2, status,
	).Scan(scanMitigation(&m)...); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return mitigation.Mitigation{}, fmt.Errorf("mitigation %d %w", id, ErrNotFound)
		}
		return mitigation.Mitigation{}, fmt.Errorf("update mitigation %d gates: %w", id, err)
	}
	m.Gate1, m.Gate2, m.Status = gate1, gate2, status
	return m, nil
}

// Get returns one mitigation.
func (s *Mitigations) Get(ctx context.Context, id int64) (mitigation.Mitigation, error) {
	if s == nil {
		return mitigation.Mitigation{}, errors.New("mitigations store: postgres not configured")
	}
	var m mitigation.Mitigation
	err := s.pool.QueryRow(ctx, `SELECT `+mitigationColumns+` FROM harness.mitigations WHERE id = $1`, id).Scan(scanMitigation(&m)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return mitigation.Mitigation{}, fmt.Errorf("mitigation %d %w", id, ErrNotFound)
	}
	if err != nil {
		return mitigation.Mitigation{}, fmt.Errorf("read mitigation %d: %w", id, err)
	}
	return m, nil
}

// List returns mitigations matching the filter, newest first, exactly as
// stored. A caller that needs current gates evaluates the candidates it cares
// about, so a status change is a recorded event rather than a read side effect.
func (s *Mitigations) List(ctx context.Context, f MitigationFilter) ([]mitigation.Mitigation, error) {
	if s == nil {
		return nil, errors.New("mitigations store: postgres not configured")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx, `
		SELECT `+mitigationColumns+` FROM harness.mitigations
		WHERE ($1::bigint = 0 OR engagement_id = $1)
		  AND ($2::bigint = 0 OR finding_id = $2)
		  AND ($3 = '' OR status = $3)
		ORDER BY created_at DESC, id DESC
		LIMIT $4`, f.EngagementID, f.FindingID, f.Status, limit)
	if err != nil {
		return nil, fmt.Errorf("list mitigations: %w", err)
	}
	defer rows.Close()
	var out []mitigation.Mitigation
	for rows.Next() {
		var m mitigation.Mitigation
		if err := rows.Scan(scanMitigation(&m)...); err != nil {
			return nil, fmt.Errorf("scan mitigation: %w", err)
		}
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list mitigations: %w", err)
	}
	return out, nil
}

// subject reads the finding a mitigation is generated for.
func (s *Mitigations) subject(ctx context.Context, findingID int64) (mitigation.Subject, error) {
	var sub mitigation.Subject
	err := s.pool.QueryRow(ctx, `
		SELECT v.id, v.engagement_id, COALESCE(v.cwe, ''),
		       COALESCE(v.evidence->>'vulnerability_type', ''), lower(v.severity),
		       COALESCE(v.attck_technique_id, ''), COALESCE(v.evidence->>'cve_id', ''),
		       COALESCE(v.remediation, '')
		FROM harness.vulnerabilities v WHERE v.id = $1`, findingID).
		Scan(&sub.FindingID, &sub.EngagementID, &sub.CWE, &sub.Class, &sub.Severity,
			&sub.ATTCKTechnique, &sub.CVE, &sub.Remediation)
	if errors.Is(err, pgx.ErrNoRows) {
		return mitigation.Subject{}, fmt.Errorf("finding %d %w", findingID, ErrNotFound)
	}
	if err != nil {
		return mitigation.Subject{}, fmt.Errorf("read finding %d: %w", findingID, err)
	}
	return sub, nil
}

// validatedRule returns the finding's most recent generated rule whose
// validation fired on every positive and stayed quiet on the negative and
// near-miss sets, preferring a rule generated from the finding itself. 0 when
// no such rule exists.
func (s *Mitigations) validatedRule(ctx context.Context, engagementID, findingID int64, technique string) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `
		SELECT id FROM harness.generated_rules
		WHERE engagement_id = $1 AND status <> 'rejected'
		  AND ($3 = '' OR cardinality(techniques) = 0 OR $3 = ANY(techniques))
		  AND COALESCE((validation->>'positive')::int, 0) > 0
		  AND COALESCE((validation->>'matched_positive')::int, 0) = COALESCE((validation->>'positive')::int, 0)
		  AND COALESCE((validation->>'matched_negative')::int, 0) = 0
		  AND COALESCE((validation->>'matched_near_miss')::int, 0) = 0
		ORDER BY (source_kind = 'finding' AND source_id = $2) DESC, created_at DESC, id DESC
		LIMIT 1`, engagementID, findingID, technique).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("read generated rule for finding %d: %w", findingID, err)
	}
	return id, nil
}

// detectionGate reads the latest adjudication of the finding's technique.
func (s *Mitigations) detectionGate(ctx context.Context, m mitigation.Mitigation) (mitigation.Gate, error) {
	if m.Kind == mitigation.KindRemediation || m.DetectionRuleID == 0 {
		return mitigation.Gate{State: mitigation.GateNotApplicable, Detail: "no detection rule is part of this mitigation"}, nil
	}
	technique, err := s.findingTechnique(ctx, m.FindingID)
	if err != nil {
		return mitigation.Gate{}, err
	}
	var (
		fact mitigation.DetectionFact
		at   time.Time
	)
	err = s.pool.QueryRow(ctx, `
		SELECT id, verdict, COALESCE(match_basis, ''), COALESCE(rule_id, ''), created_at
		FROM harness.detection_results
		WHERE engagement_id = $1 AND ($2 = '' OR COALESCE(attck_technique_id, '') = $2)
		ORDER BY created_at DESC, id DESC LIMIT 1`, m.EngagementID, technique).
		Scan(&fact.ResultID, &fact.Verdict, &fact.Basis, &fact.RuleID, &at)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return mitigation.Gate{}, fmt.Errorf("read adjudication for mitigation %d: %w", m.ID, err)
	}
	if err == nil {
		fact.Found, fact.At = true, at
	}
	return mitigation.DetectionGate(m.Kind, m.DetectionRuleID, fact), nil
}

// remediationGate reads the latest finished retest of the finding.
func (s *Mitigations) remediationGate(ctx context.Context, m mitigation.Mitigation) (mitigation.Gate, error) {
	if m.Kind == mitigation.KindDetection || m.RemediationText == "" {
		return mitigation.Gate{State: mitigation.GateNotApplicable, Detail: "no remediation is part of this mitigation"}, nil
	}
	var (
		fact mitigation.RetestFact
		at   time.Time
	)
	err := s.pool.QueryRow(ctx, `
		SELECT run.id, res.outcome, COALESCE(run.finished_at, res.checked_at)
		FROM harness.retest_results res
		JOIN harness.retest_runs run ON run.id = res.retest_run_id
		WHERE run.baseline_engagement_id = $1 AND res.finding_id = $2 AND run.status = 'finished'
		ORDER BY run.finished_at DESC NULLS LAST, res.checked_at DESC LIMIT 1`,
		m.EngagementID, m.FindingID).
		Scan(&fact.RunID, &fact.Outcome, &at)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return mitigation.Gate{}, fmt.Errorf("read retest for mitigation %d: %w", m.ID, err)
	}
	if err == nil {
		fact.Found, fact.At = true, at
	}
	return mitigation.RemediationGate(m.Kind, m.RemediationText, fact), nil
}

func (s *Mitigations) findingTechnique(ctx context.Context, findingID int64) (string, error) {
	var technique string
	err := s.pool.QueryRow(ctx, `SELECT COALESCE(attck_technique_id, '') FROM harness.vulnerabilities WHERE id = $1`, findingID).Scan(&technique)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", fmt.Errorf("finding %d %w", findingID, ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("read finding %d technique: %w", findingID, err)
	}
	return technique, nil
}

// scanMitigation returns the scan targets for mitigationColumns, in order.
func scanMitigation(m *mitigation.Mitigation) []any {
	return []any{
		&m.ID, &m.EngagementID, &m.FindingID, &m.CVEID, &m.Kind, &m.DetectionRuleID,
		&m.RemediationText, &m.Provenance, &m.Gate1, &m.Gate2, &m.Status,
		&m.CreatedAt, &m.UpdatedAt,
	}
}
