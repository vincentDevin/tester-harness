package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/attck"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

var ValidFindingStatuses = []string{"open", "confirmed", "remediated", "accepted_risk", "false_positive"}

func IsValidFindingStatus(s string) bool {
	for _, v := range ValidFindingStatuses {
		if s == v {
			return true
		}
	}
	return false
}

var ValidCoverageStates = []string{"run", "not_run", "out_of_scope"}

func IsValidCoverageState(s string) bool {
	for _, v := range ValidCoverageStates {
		if s == v {
			return true
		}
	}
	return false
}

type Finding struct {
	ID                    int64      `json:"id"`
	EngagementID          int64      `json:"engagement_id"`
	TargetID              string     `json:"target_id"`
	Fingerprint           string     `json:"fingerprint"`
	Title                 string     `json:"title"`
	Severity              string     `json:"severity"`
	CWE                   string     `json:"cwe,omitempty"`
	Status                string     `json:"status"`
	EvidenceGrade         string     `json:"evidence_grade"`
	Owner                 string     `json:"owner,omitempty"`
	CVSSVector            string     `json:"cvss_vector,omitempty"`
	CVSSScore             *float64   `json:"cvss_score,omitempty"`
	ATTCKTechniqueID      string     `json:"attck_technique_id,omitempty"`
	ATTCKTechniqueName    string     `json:"attck_technique_name,omitempty"`
	Remediation           string     `json:"remediation,omitempty"`
	AcceptedRiskRationale string     `json:"accepted_risk_rationale,omitempty"`
	DueDate               *time.Time `json:"due_date,omitempty"`
	CreatedAt             time.Time  `json:"created_at"`

	Evidence map[string]any `json:"evidence,omitempty"`

	// FixVerifiedAt is when a retest showed the fix holds. A remediated
	// finding without it is claimed fixed, not shown to be.
	FixVerifiedAt *time.Time `json:"fix_verified_at,omitempty"`
	UpdatedAt     time.Time  `json:"updated_at"`
	// RecordedByKey is the client key whose session recorded the finding
	// first; "" for the shared admin token or local stdio.
	RecordedByKey string `json:"recorded_by_key,omitempty"`
	// Confirmations are the independent verifications recorded with the
	// finding; a high or critical one needs at least two.
	Confirmations json.RawMessage `json:"confirmations,omitempty"`
}

// Target is the asset the finding was recorded against, as the agent named
// it (a URL, a host, host:port or an address); "" when it named none.
func (f Finding) Target() string {
	t, _ := f.Evidence["target"].(string)
	return strings.TrimSpace(t)
}

const findingSelectColumns = `
	id, COALESCE(engagement_id, 0), target_id, fingerprint, title, severity,
	COALESCE(cwe, ''), status, COALESCE(evidence_grade, 'reported'), COALESCE(owner, ''), COALESCE(cvss_vector, ''),
	cvss_score, COALESCE(attck_technique_id, ''), COALESCE(remediation, ''),
	COALESCE(accepted_risk_rationale, ''), due_date, created_at, evidence,
	fix_verified_at, updated_at, COALESCE(recorded_by_key, ''), confirmations`

func scanFinding(row pgx.Row) (Finding, error) {
	var f Finding
	var evidenceRaw, confirmations []byte
	if err := row.Scan(
		&f.ID, &f.EngagementID, &f.TargetID, &f.Fingerprint, &f.Title, &f.Severity,
		&f.CWE, &f.Status, &f.EvidenceGrade, &f.Owner, &f.CVSSVector, &f.CVSSScore, &f.ATTCKTechniqueID,
		&f.Remediation, &f.AcceptedRiskRationale, &f.DueDate, &f.CreatedAt, &evidenceRaw,
		&f.FixVerifiedAt, &f.UpdatedAt, &f.RecordedByKey, &confirmations,
	); err != nil {
		return Finding{}, err
	}
	if len(evidenceRaw) > 0 {

		_ = json.Unmarshal(evidenceRaw, &f.Evidence)
	}

	if len(confirmations) > 0 {
		f.Confirmations = json.RawMessage(confirmations)
	}
	if f.ATTCKTechniqueID != "" {
		if name, ok := attck.Name(f.ATTCKTechniqueID); ok {
			f.ATTCKTechniqueName = name
		}
	}
	return f, nil
}

func validateFindingFields(status, attckID, cvssVector string, cvssScore *float64, rationale string) (normalizedATTCK string, err error) {
	if status != "" && !IsValidFindingStatus(status) {
		return "", fmt.Errorf("invalid finding status %q (allowed: %s)", status, strings.Join(ValidFindingStatuses, ", "))
	}
	if status == "accepted_risk" && strings.TrimSpace(rationale) == "" {
		return "", errors.New("accepted_risk requires accepted_risk_rationale: an accepted risk with no stated reason is the gap an auditor flags")
	}
	if cvssScore != nil && (*cvssScore < 0 || *cvssScore > 10) {
		return "", fmt.Errorf("cvss_score %.1f out of range (0.0-10.0)", *cvssScore)
	}
	if strings.TrimSpace(cvssVector) != "" && !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(cvssVector)), "CVSS:") {
		return "", fmt.Errorf("cvss_vector %q does not look like a CVSS vector string (expected a CVSS:3.1/... or CVSS:4.0/... prefix)", cvssVector)
	}

	return attck.Validate(attckID)
}

func (e *Engagements) GetFinding(ctx context.Context, id int64) (Finding, error) {
	if e == nil {
		return Finding{}, errors.New("engagements store: postgres not configured")
	}
	q := `SELECT ` + findingSelectColumns + ` FROM harness.vulnerabilities WHERE id = $1`
	f, err := scanFinding(e.pool.QueryRow(ctx, q, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Finding{}, fmt.Errorf("finding %d %w", id, ErrNotFound)
		}
		return Finding{}, fmt.Errorf("get finding %d: %w", id, err)
	}
	return f, nil
}

type FindingOccurrence struct {
	FindingID      int64     `json:"finding_id"`
	EngagementID   int64     `json:"engagement_id"`
	EngagementName string    `json:"engagement_name"`
	Status         string    `json:"status"`
	EvidenceGrade  string    `json:"evidence_grade"`
	Severity       string    `json:"severity"`
	CreatedAt      time.Time `json:"created_at"`
}

func (e *Engagements) FindingHistory(ctx context.Context, targetID uuid.UUID, fingerprint string) ([]FindingOccurrence, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	if strings.TrimSpace(fingerprint) == "" {
		return nil, errors.New("fingerprint is required")
	}

	const q = `
		SELECT v.id, COALESCE(v.engagement_id, 0), COALESCE(e.name, ''), v.status, v.evidence_grade, v.severity, v.created_at
		FROM harness.vulnerabilities v
		LEFT JOIN harness.engagements e ON e.id = v.engagement_id
		WHERE v.target_id = $1 AND v.fingerprint = $2
		ORDER BY v.created_at DESC, v.id DESC
	`
	return collect(ctx, e.pool, "finding history", func(r pgx.Row) (o FindingOccurrence, err error) {
		err = r.Scan(&o.FindingID, &o.EngagementID, &o.EngagementName, &o.Status, &o.EvidenceGrade, &o.Severity, &o.CreatedAt)
		return o, err
	}, q, targetID, fingerprint)
}

func (e *Engagements) IsRecurring(ctx context.Context, targetID uuid.UUID, fingerprint string, excludeEngagementID int64) (bool, error) {
	if e == nil {
		return false, errors.New("engagements store: postgres not configured")
	}
	const q = `
		SELECT EXISTS(
			SELECT 1 FROM harness.vulnerabilities
			WHERE target_id = $1 AND fingerprint = $2
			  AND (engagement_id IS NULL OR engagement_id <> $3)
		)`
	var exists bool
	if err := e.pool.QueryRow(ctx, q, targetID, fingerprint, excludeEngagementID).Scan(&exists); err != nil {
		return false, fmt.Errorf("is recurring: %w", err)
	}
	return exists, nil
}

type ScopeCoverage struct {
	EngagementID int64     `json:"engagement_id"`
	TestID       string    `json:"test_id"`
	State        string    `json:"state"`
	Reason       string    `json:"reason,omitempty"`
	RecordedAt   time.Time `json:"recorded_at"`
}

func (e *Engagements) RecordScopeCoverage(ctx context.Context, in ScopeCoverage) error {
	if e == nil {
		return errors.New("engagements store: postgres not configured")
	}
	if in.EngagementID == 0 {
		return errors.New("engagement_id is required")
	}
	if strings.TrimSpace(in.TestID) == "" {
		return errors.New("test_id is required")
	}
	if !IsValidCoverageState(in.State) {
		return fmt.Errorf("invalid coverage state %q (allowed: %s)", in.State, strings.Join(ValidCoverageStates, ", "))
	}
	if in.State != "run" && strings.TrimSpace(in.Reason) == "" {
		return fmt.Errorf("state %q requires a reason: an unexplained gap is indistinguishable from an oversight, which is what this record exists to prevent", in.State)
	}

	const q = `
		INSERT INTO harness.engagement_scope_coverage (engagement_id, test_id, state, reason)
		VALUES ($1, $2, $3, NULLIF($4, ''))
		ON CONFLICT (engagement_id, test_id) DO UPDATE
		SET state = EXCLUDED.state, reason = EXCLUDED.reason, recorded_at = now()
	`
	if _, err := e.pool.Exec(ctx, q, in.EngagementID, strings.TrimSpace(in.TestID), in.State, in.Reason); err != nil {
		return fmt.Errorf("record scope coverage: %w", err)
	}
	return nil
}

func (e *Engagements) ListScopeCoverage(ctx context.Context, engagementID int64, state string) ([]ScopeCoverage, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	if state != "" && !IsValidCoverageState(state) {
		return nil, fmt.Errorf("invalid coverage state %q (allowed: %s)", state, strings.Join(ValidCoverageStates, ", "))
	}

	q := `
		SELECT engagement_id, test_id, state, COALESCE(reason, ''), recorded_at
		FROM harness.engagement_scope_coverage
		WHERE engagement_id = $1`
	args := []any{engagementID}
	if state != "" {
		q += ` AND state = $2`
		args = append(args, state)
	}
	q += ` ORDER BY state, test_id`

	return collect(ctx, e.pool, "list scope coverage", func(r pgx.Row) (c ScopeCoverage, err error) {
		err = r.Scan(&c.EngagementID, &c.TestID, &c.State, &c.Reason, &c.RecordedAt)
		return c, err
	}, q, args...)
}

func (e *Engagements) ScopeCoverageSummary(ctx context.Context, engagementID int64) (map[string]int, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	const q = `
		SELECT state, COUNT(*)
		FROM harness.engagement_scope_coverage
		WHERE engagement_id = $1
		GROUP BY state
	`
	rows, err := e.pool.Query(ctx, q, engagementID)
	if err != nil {
		return nil, fmt.Errorf("scope coverage summary: %w", err)
	}
	defer rows.Close()

	out := make(map[string]int, len(ValidCoverageStates))
	for _, s := range ValidCoverageStates {
		out[s] = 0
	}
	for rows.Next() {
		var state string
		var n int
		if err := rows.Scan(&state, &n); err != nil {
			return nil, fmt.Errorf("scan scope coverage summary: %w", err)
		}
		out[state] = n
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("scope coverage summary rows: %w", err)
	}
	return out, nil
}

type FindingFilter struct {
	TargetID      *uuid.UUID
	EngagementID  *int64
	Severity      string
	Status        string
	EvidenceGrade string
	// Owner matches a finding's owner, ignoring case.
	Owner string
	// DueBy keeps findings due on or before this date.
	DueBy *time.Time
	// Overdue keeps open and confirmed findings whose due date has passed.
	Overdue bool
	// Fingerprint keeps the findings that are the same issue.
	Fingerprint string
	Limit       int
	Offset      int
}

func (f FindingFilter) where() (string, []any) {
	clauses := []string{}
	args := []any{}
	add := func(frag string, val any) {
		args = append(args, val)
		clauses = append(clauses, fmt.Sprintf(frag, len(args)))
	}
	if f.TargetID != nil {
		add("target_id = $%d", *f.TargetID)
	}
	if f.EngagementID != nil {
		add("engagement_id = $%d", *f.EngagementID)
	}
	if s := strings.TrimSpace(f.Severity); s != "" {
		add("upper(severity) = upper($%d)", s)
	}
	if s := strings.TrimSpace(f.Status); s != "" {
		add("status = $%d", s)
	}
	if s := strings.TrimSpace(f.EvidenceGrade); s != "" {
		add("evidence_grade = $%d", s)
	}
	if s := strings.TrimSpace(f.Owner); s != "" {
		add("lower(owner) = lower($%d)", s)
	}
	if f.DueBy != nil {
		add("due_date <= $%d::date", f.DueBy.Format(time.DateOnly))
	}
	if f.Overdue {
		clauses = append(clauses, "due_date < current_date AND status IN ('open', 'confirmed')")
	}
	if f.Fingerprint != "" {
		add("fingerprint = $%d", f.Fingerprint)
	}
	if len(clauses) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(clauses, " AND "), args
}

func (e *Engagements) SearchFindings(ctx context.Context, f FindingFilter) ([]Finding, int, error) {
	if e == nil {
		return nil, 0, errors.New("engagements store: postgres not configured")
	}
	if f.Status != "" && !IsValidFindingStatus(f.Status) {
		return nil, 0, fmt.Errorf("invalid finding status %q (allowed: %s)", f.Status, strings.Join(ValidFindingStatuses, ", "))
	}

	where, args := f.where()

	var total int
	if err := e.pool.QueryRow(ctx, `SELECT COUNT(*) FROM harness.vulnerabilities`+where, args...).Scan(&total); err != nil {
		return nil, 0, fmt.Errorf("count findings: %w", err)
	}

	q := `SELECT ` + findingSelectColumns + ` FROM harness.vulnerabilities` + where +
		` ORDER BY created_at DESC, id DESC`
	if f.Limit > 0 {
		args = append(args, f.Limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	if f.Offset > 0 {
		args = append(args, f.Offset)
		q += fmt.Sprintf(" OFFSET $%d", len(args))
	}

	out, err := collect(ctx, e.pool, "list findings", scanFinding, q, args...)
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

type FindingStats struct {
	Total      int            `json:"total"`
	BySeverity map[string]int `json:"by_severity"`
	ByStatus   map[string]int `json:"by_status"`
}

func (e *Engagements) FindingStatsFor(ctx context.Context, f FindingFilter) (FindingStats, error) {
	if e == nil {
		return FindingStats{}, errors.New("engagements store: postgres not configured")
	}
	where, args := f.where()

	out := FindingStats{
		BySeverity: map[string]int{},
		ByStatus:   map[string]int{},
	}
	for _, s := range ValidFindingStatuses {
		out.ByStatus[s] = 0
	}

	rows, err := e.pool.Query(ctx,
		`SELECT lower(severity), status, COUNT(*) FROM harness.vulnerabilities`+where+
			` GROUP BY lower(severity), status`, args...)
	if err != nil {
		return FindingStats{}, fmt.Errorf("finding stats: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var sev, status string
		var n int
		if err := rows.Scan(&sev, &status, &n); err != nil {
			return FindingStats{}, fmt.Errorf("scan finding stats: %w", err)
		}
		out.BySeverity[sev] += n
		out.ByStatus[status] += n
		out.Total += n
	}
	if err := rows.Err(); err != nil {
		return FindingStats{}, fmt.Errorf("finding stats rows: %w", err)
	}
	return out, nil
}

func (e *Engagements) DeleteFinding(ctx context.Context, id int64) error {
	if e == nil {
		return errors.New("engagements store: postgres not configured")
	}
	tag, err := e.pool.Exec(ctx, `DELETE FROM harness.vulnerabilities WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete finding %d: %w", id, err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("finding %d %w", id, ErrNotFound)
	}
	return nil
}

// How a fingerprint comparison classes a finding. Nothing was re-run, so a
// baseline finding not recorded again is not re-observed, never fixed.
const (
	RetestNotReobserved = "not_reobserved"
	RetestStillOpen     = "still_open"
	RetestRegressed     = "regressed"
	RetestNew           = "new"
)

type RetestFinding struct {
	Finding

	Bucket string `json:"bucket"`

	BaselineStatus string `json:"baseline_status,omitempty"`

	BaselineID int64 `json:"baseline_finding_id,omitempty"`
}

// RetestDiff classifies a retest's findings against its baseline. Findings
// set aside as false positives or accepted risks take no part.
func (e *Engagements) RetestDiff(ctx context.Context, baselineID, currentID int64) ([]RetestFinding, error) {
	if e == nil {
		return nil, errors.New("engagements store: postgres not configured")
	}
	if baselineID == currentID {
		return nil, errors.New("baseline and current must be different engagements")
	}

	const q = `
		WITH base AS (
			SELECT ` + findingSelectColumns + `
			FROM harness.vulnerabilities WHERE engagement_id = $1 AND status NOT IN ('false_positive', 'accepted_risk')
		),
		curr AS (
			SELECT ` + findingSelectColumns + `
			FROM harness.vulnerabilities WHERE engagement_id = $2 AND status NOT IN ('false_positive', 'accepted_risk')
		)
		SELECT c.*, 
			CASE
				WHEN b.id IS NULL THEN 'new'
				WHEN b.status = 'remediated' THEN 'regressed'
				ELSE 'still_open'
			END AS bucket,
			COALESCE(b.status, '') AS baseline_status,
			COALESCE(b.id, 0) AS baseline_id
		FROM curr c
		LEFT JOIN base b ON b.fingerprint = c.fingerprint
		UNION ALL
		SELECT b.*, 'not_reobserved' AS bucket, b.status AS baseline_status, b.id AS baseline_id
		FROM base b
		LEFT JOIN curr c ON c.fingerprint = b.fingerprint
		WHERE c.id IS NULL
		ORDER BY 6, 1
	`

	return collect(ctx, e.pool, "retest diff", func(r pgx.Row) (rf RetestFinding, err error) {
		var evidenceRaw, confirmations []byte
		if err = r.Scan(
			&rf.ID, &rf.EngagementID, &rf.TargetID, &rf.Fingerprint, &rf.Title, &rf.Severity,
			&rf.CWE, &rf.Status, &rf.EvidenceGrade, &rf.Owner, &rf.CVSSVector, &rf.CVSSScore, &rf.ATTCKTechniqueID,
			&rf.Remediation, &rf.AcceptedRiskRationale, &rf.DueDate, &rf.CreatedAt, &evidenceRaw,
			&rf.FixVerifiedAt, &rf.UpdatedAt, &rf.RecordedByKey, &confirmations,
			&rf.Bucket, &rf.BaselineStatus, &rf.BaselineID,
		); err != nil {
			return rf, err
		}
		if len(evidenceRaw) > 0 {
			_ = json.Unmarshal(evidenceRaw, &rf.Evidence)
		}
		if len(confirmations) > 0 {
			rf.Confirmations = json.RawMessage(confirmations)
		}
		if rf.ATTCKTechniqueID != "" {
			if name, ok := attck.Name(rf.ATTCKTechniqueID); ok {
				rf.ATTCKTechniqueName = name
			}
		}
		return rf, nil
	}, q, baselineID, currentID)
}
