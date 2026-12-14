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

// Observation kinds: the activity that exercised a technique.
const (
	ObservationKindExploitAttempt = "exploit_attempt"
	ObservationKindBeaconTest     = "beacon_test"
	ObservationKindToolRun        = "tool_run"
)

// TechniqueObservations stores technique observations — the one subject a
// detection verdict hangs off. Any activity that exercised an ATT&CK technique
// (an executed exploit attempt, a deployed beacon/persistence test, an
// attributed tool run) is one observation, identified by its (kind, ref_id,
// technique). Verdicts and the coverage grid read observations, so beacon tests
// and tool runs are adjudicable and charted, not only exploit attempts.
type TechniqueObservations struct {
	pool *Pool
}

func NewTechniqueObservations(pool *Pool) *TechniqueObservations {
	if pool == nil {
		return nil
	}
	return &TechniqueObservations{pool: pool}
}

// TechniqueObservation is one recorded exercise of a technique.
type TechniqueObservation struct {
	ID               int64      `json:"id"`
	EngagementID     int64      `json:"engagement_id"`
	Kind             string     `json:"kind"`
	RefID            int64      `json:"ref_id"`
	ATTCKTechniqueID string     `json:"attck_technique_id,omitempty"`
	Asset            string     `json:"asset,omitempty"`
	Marker           string     `json:"marker,omitempty"`
	Vantage          string     `json:"vantage,omitempty"`
	StartedAt        time.Time  `json:"started_at"`
	FinishedAt       *time.Time `json:"finished_at,omitempty"`
	CreatedAt        time.Time  `json:"created_at"`
	UpdatedAt        time.Time  `json:"updated_at"`
}

// ObserveInput records (or refreshes) one observation.
type ObserveInput struct {
	EngagementID     int64
	Kind             string
	RefID            int64
	ATTCKTechniqueID string
	Asset            string
	Marker           string
	Vantage          string
	StartedAt        time.Time
	FinishedAt       *time.Time
}

const observationColumns = `
	id, engagement_id, kind, ref_id, attck_technique_id,
	asset, marker, vantage, started_at, finished_at, created_at, updated_at`

func validObservationKind(kind string) bool {
	switch kind {
	case ObservationKindExploitAttempt, ObservationKindBeaconTest, ObservationKindToolRun:
		return true
	default:
		return false
	}
}

// Upsert records an observation, or refreshes an existing one for the same
// subject (its asset, marker, vantage and finished time). started_at is set
// once, by the first observation, and never moved.
func (s *TechniqueObservations) Upsert(ctx context.Context, in ObserveInput) (TechniqueObservation, error) {
	if s == nil {
		return TechniqueObservation{}, errors.New("technique observations store: postgres not configured")
	}
	return upsertObservation(ctx, s.pool, in)
}

// upsertObservation runs the upsert against a pool or a transaction, so the
// activity stores can mint an observation inside their own write.
func upsertObservation(ctx context.Context, db rowQuerier, in ObserveInput) (TechniqueObservation, error) {
	kind := strings.TrimSpace(in.Kind)
	if !validObservationKind(kind) {
		return TechniqueObservation{}, fmt.Errorf("technique observation: unknown kind %q", in.Kind)
	}
	attckID := ""
	if strings.TrimSpace(in.ATTCKTechniqueID) != "" {
		v, err := attck.Validate(in.ATTCKTechniqueID)
		if err != nil {
			return TechniqueObservation{}, fmt.Errorf("technique observation: %w", err)
		}
		attckID = v
	}
	started := in.StartedAt
	if started.IsZero() {
		started = time.Now().UTC()
	}

	const q = `
		INSERT INTO harness.technique_observations
			(engagement_id, kind, ref_id, attck_technique_id, asset, marker, vantage, started_at, finished_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
		ON CONFLICT (kind, ref_id, attck_technique_id) DO UPDATE SET
			asset       = EXCLUDED.asset,
			marker      = EXCLUDED.marker,
			vantage     = EXCLUDED.vantage,
			finished_at = EXCLUDED.finished_at,
			updated_at  = now()
		RETURNING ` + observationColumns

	return scanObservation(db.QueryRow(ctx, q,
		in.EngagementID, kind, in.RefID, attckID,
		in.Asset, in.Marker, in.Vantage, started, in.FinishedAt))
}

// Get returns one observation by id, or pgx.ErrNoRows if it is absent.
func (s *TechniqueObservations) Get(ctx context.Context, id int64) (TechniqueObservation, error) {
	if s == nil {
		return TechniqueObservation{}, errors.New("technique observations store: postgres not configured")
	}
	return scanObservation(s.pool.QueryRow(ctx, `
		SELECT `+observationColumns+`
		FROM harness.technique_observations
		WHERE id = $1`, id))
}

// ByRef returns the observation a source row produced (the first, when it
// exercised several techniques), or pgx.ErrNoRows if it produced none.
func (s *TechniqueObservations) ByRef(ctx context.Context, kind string, refID int64) (TechniqueObservation, error) {
	if s == nil {
		return TechniqueObservation{}, errors.New("technique observations store: postgres not configured")
	}
	return scanObservation(s.pool.QueryRow(ctx, `
		SELECT `+observationColumns+`
		FROM harness.technique_observations
		WHERE kind = $1 AND ref_id = $2
		ORDER BY id LIMIT 1`, kind, refID))
}

// ListForEngagement returns an engagement's observations, newest first.
func (s *TechniqueObservations) ListForEngagement(ctx context.Context, engagementID int64, limit int) ([]TechniqueObservation, error) {
	if s == nil {
		return nil, errors.New("technique observations store: postgres not configured")
	}
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}
	return collect(ctx, s.pool, "list technique observations", scanObservation, `
		SELECT `+observationColumns+`
		FROM harness.technique_observations
		WHERE engagement_id = $1
		ORDER BY started_at DESC, id DESC
		LIMIT $2`, engagementID, limit)
}

func scanObservation(row pgx.Row) (TechniqueObservation, error) {
	// attck_technique_id, asset, marker and vantage are NOT NULL DEFAULT '',
	// so they scan straight into strings.
	var o TechniqueObservation
	err := row.Scan(
		&o.ID, &o.EngagementID, &o.Kind, &o.RefID, &o.ATTCKTechniqueID,
		&o.Asset, &o.Marker, &o.Vantage, &o.StartedAt, &o.FinishedAt, &o.CreatedAt, &o.UpdatedAt)
	if err != nil {
		return TechniqueObservation{}, err
	}
	return o, nil
}
