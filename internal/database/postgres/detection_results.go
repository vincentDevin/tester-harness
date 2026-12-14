package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/attck"

	"github.com/jackc/pgx/v5"
)

type DetectionResults struct {
	pool *Pool
}

func NewDetectionResults(pool *Pool) *DetectionResults {
	if pool == nil {
		return nil
	}
	return &DetectionResults{pool: pool}
}

type DetectionResult struct {
	ID           int64 `json:"id"`
	EngagementID int64 `json:"engagement_id"`

	// ObservationID is the technique observation this verdict adjudicates.
	ObservationID int64 `json:"observation_id"`

	// ExploitAttemptID is the attempt for an exploit_attempt observation, 0 for
	// a beacon-test or tool-run observation.
	ExploitAttemptID  int64     `json:"exploit_attempt_id,omitempty"`
	AttemptExecutedAt time.Time `json:"attempt_executed_at"`
	ATTCKTechniqueID  string    `json:"attck_technique_id,omitempty"`

	Source        string `json:"source"`
	SourceVersion string `json:"source_version,omitempty"`

	Verdict string `json:"verdict"`

	QueryWindowFrom *time.Time `json:"query_window_from,omitempty"`
	QueryWindowTo   *time.Time `json:"query_window_to,omitempty"`
	QueryStatus     string     `json:"query_status"`
	QueryError      string     `json:"query_error,omitempty"`

	AlertRef      string     `json:"alert_ref,omitempty"`
	AlertSeverity string     `json:"alert_severity,omitempty"`
	AlertCount    int        `json:"alert_count"`
	ObservedAt    *time.Time `json:"observed_at,omitempty"`

	DetectionLatencyMS *int64 `json:"detection_latency_ms,omitempty"`

	EvidenceAddresses []string `json:"evidence_addresses"`

	// RuleID and RuleName identify the detection rule the verdict rests on, and
	// MatchBasis how it was reached (marker, technique or time_and_host).
	RuleID     string `json:"rule_id,omitempty"`
	RuleName   string `json:"rule_name,omitempty"`
	MatchBasis string `json:"match_basis,omitempty"`

	AdjudicatedBy string `json:"adjudicated_by,omitempty"`
	Notes         string `json:"notes,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (d DetectionResult) Detected() bool { return d.Verdict == "detected" }

func (d DetectionResult) Conclusive() bool { return d.QueryStatus == "answered" }

type RecordDetectionInput struct {
	EngagementID      int64
	ObservationID     int64
	ExploitAttemptID  int64
	AttemptExecutedAt time.Time
	ATTCKTechniqueID  string

	Source        string
	SourceVersion string

	Verdict string

	QueryWindowFrom *time.Time
	QueryWindowTo   *time.Time
	QueryStatus     string
	QueryError      string

	AlertRef      string
	AlertSeverity string
	AlertCount    int
	ObservedAt    *time.Time

	EvidenceAddresses []string

	RuleID     string
	RuleName   string
	MatchBasis string

	AdjudicatedBy string
	Notes         string
}

const detectionColumns = `
	id, engagement_id, observation_id, exploit_attempt_id, attempt_executed_at, attck_technique_id,
	source, source_version, verdict,
	query_window_from, query_window_to, query_status, query_error,
	alert_ref, alert_severity, alert_count, observed_at, detection_latency_ms,
	evidence_addresses, rule_id, rule_name, match_basis, adjudicated_by, notes, created_at, updated_at`

func (s *DetectionResults) Record(ctx context.Context, in RecordDetectionInput) (DetectionResult, error) {
	if s == nil {
		return DetectionResult{}, errors.New("detection results store: postgres not configured")
	}

	attckID, err := attck.Validate(in.ATTCKTechniqueID)
	if err != nil {
		return DetectionResult{}, fmt.Errorf("detection result: %w", err)
	}

	addresses := in.EvidenceAddresses
	if addresses == nil {
		addresses = []string{}
	}
	verdict := strings.TrimSpace(in.Verdict)
	if verdict == "" {

		verdict = "unknown"
	}
	status := strings.TrimSpace(in.QueryStatus)
	if status == "" {
		status = "error"
	}

	// A verdict hangs off a technique observation. The adjudication layer passes
	// a rich, pre-made observation; a caller that knows only the exploit attempt
	// (a connector, a direct writer) has its exploit_attempt observation minted
	// here from the attempt, technique and time it already carries.
	observationID := in.ObservationID
	if observationID == 0 {
		if in.ExploitAttemptID == 0 {
			return DetectionResult{}, errors.New("detection result: an observation_id or exploit_attempt_id is required")
		}
		executedAt := in.AttemptExecutedAt
		obs, oerr := upsertObservation(ctx, s.pool, ObserveInput{
			EngagementID:     in.EngagementID,
			Kind:             ObservationKindExploitAttempt,
			RefID:            in.ExploitAttemptID,
			ATTCKTechniqueID: attckID,
			StartedAt:        executedAt,
			FinishedAt:       &executedAt,
		})
		if oerr != nil {
			return DetectionResult{}, fmt.Errorf("detection result: ensure observation: %w", oerr)
		}
		observationID = obs.ID
	}

	const q = `
		INSERT INTO harness.detection_results
			(engagement_id, observation_id, exploit_attempt_id, attempt_executed_at, attck_technique_id,
			 source, source_version, verdict,
			 query_window_from, query_window_to, query_status, query_error,
			 alert_ref, alert_severity, alert_count, observed_at,
			 evidence_addresses, rule_id, rule_name, match_basis, adjudicated_by, notes)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22)
		ON CONFLICT (observation_id, source) DO UPDATE SET
			exploit_attempt_id  = EXCLUDED.exploit_attempt_id,
			rule_id             = EXCLUDED.rule_id,
			rule_name           = EXCLUDED.rule_name,
			match_basis         = EXCLUDED.match_basis,
			attempt_executed_at = EXCLUDED.attempt_executed_at,
			attck_technique_id  = EXCLUDED.attck_technique_id,
			source_version      = EXCLUDED.source_version,
			verdict             = EXCLUDED.verdict,
			query_window_from   = EXCLUDED.query_window_from,
			query_window_to     = EXCLUDED.query_window_to,
			query_status        = EXCLUDED.query_status,
			query_error         = EXCLUDED.query_error,
			alert_ref           = EXCLUDED.alert_ref,
			alert_severity      = EXCLUDED.alert_severity,
			alert_count         = EXCLUDED.alert_count,
			observed_at         = EXCLUDED.observed_at,
			evidence_addresses  = EXCLUDED.evidence_addresses,
			adjudicated_by      = EXCLUDED.adjudicated_by,
			notes               = EXCLUDED.notes,
			updated_at          = now()
		RETURNING ` + detectionColumns

	row, err := scanDetection(s.pool.QueryRow(ctx, q,
		in.EngagementID, observationID, nullIfZeroInt64(in.ExploitAttemptID), in.AttemptExecutedAt, nullIfEmpty(attckID),
		strings.TrimSpace(in.Source), in.SourceVersion, verdict,
		in.QueryWindowFrom, in.QueryWindowTo, status, in.QueryError,
		strings.TrimSpace(in.AlertRef), in.AlertSeverity, in.AlertCount, in.ObservedAt,
		addresses, strings.TrimSpace(in.RuleID), in.RuleName, strings.TrimSpace(in.MatchBasis), in.AdjudicatedBy, in.Notes))
	if err != nil {
		return DetectionResult{}, fmt.Errorf("record detection result: %w", err)
	}
	return row, nil
}

func (s *DetectionResults) ListForEngagement(ctx context.Context, engagementID int64, limit int) ([]DetectionResult, error) {
	if s == nil {
		return nil, errors.New("detection results store: postgres not configured")
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	return collect(ctx, s.pool, "list detection results", scanDetection, `
		SELECT `+detectionColumns+`
		FROM harness.detection_results
		WHERE engagement_id = $1
		ORDER BY created_at DESC, id DESC
		LIMIT $2`, engagementID, limit)
}

func scanDetection(row pgx.Row) (DetectionResult, error) {
	var (
		d         DetectionResult
		attemptID *int64
		attckID   *string
		srcVer    *string
		qErr      *string
		aRef      *string
		aSev      *string
		by        *string
		notes     *string
	)
	err := row.Scan(
		&d.ID, &d.EngagementID, &d.ObservationID, &attemptID, &d.AttemptExecutedAt, &attckID,
		&d.Source, &srcVer, &d.Verdict,
		&d.QueryWindowFrom, &d.QueryWindowTo, &d.QueryStatus, &qErr,
		&aRef, &aSev, &d.AlertCount, &d.ObservedAt, &d.DetectionLatencyMS,
		&d.EvidenceAddresses, &d.RuleID, &d.RuleName, &d.MatchBasis, &by, &notes, &d.CreatedAt, &d.UpdatedAt)
	if err != nil {
		return DetectionResult{}, err
	}
	if attemptID != nil {
		d.ExploitAttemptID = *attemptID
	}
	d.ATTCKTechniqueID = derefString(attckID)
	d.SourceVersion = derefString(srcVer)
	d.QueryError = derefString(qErr)
	d.AlertRef = derefString(aRef)
	d.AlertSeverity = derefString(aSev)
	d.AdjudicatedBy = derefString(by)
	d.Notes = derefString(notes)
	if d.EvidenceAddresses == nil {
		d.EvidenceAddresses = []string{}
	}
	return d, nil
}

func derefString(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// nullIfZeroInt64 maps 0 to a SQL NULL, for optional foreign keys.
func nullIfZeroInt64(n int64) *int64 {
	if n == 0 {
		return nil
	}
	return &n
}
