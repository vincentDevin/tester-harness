package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/learning"
)

// MethodologyVersion is one version of one tunable methodology surface.
type MethodologyVersion struct {
	ID        int64           `json:"id"`
	Surface   string          `json:"surface"`
	Version   int             `json:"version"`
	Content   json.RawMessage `json:"content"`
	Note      string          `json:"note,omitempty"`
	CreatedBy string          `json:"created_by,omitempty"`
	SignoffID *int64          `json:"signoff_id,omitempty"`
	AdoptedAt *time.Time      `json:"adopted_at,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	Active    bool            `json:"active"`
}

// Methodology stores the versioned tunable surfaces a lesson may change.
type Methodology struct{ pool *Pool }

// NewMethodology returns the store over pool, or nil without one.
func NewMethodology(pool *Pool) *Methodology {
	if pool == nil {
		return nil
	}
	return &Methodology{pool: pool}
}

const methodologyColumns = `id, surface, version, content, note, created_by, signoff_id, adopted_at, created_at, active`

// Seed writes the compiled defaults as version 1 of each surface that has no
// version yet. It is idempotent, so every boot can call it.
func (s *Methodology) Seed(ctx context.Context, defaults map[string]json.RawMessage) error {
	if s == nil {
		return errors.New("methodology store: postgres not configured")
	}
	surfaces := make([]string, 0, len(defaults))
	for surface := range defaults {
		surfaces = append(surfaces, surface)
	}
	sort.Strings(surfaces)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin methodology seed: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, surface := range surfaces {
		if !learning.Tunable(surface) {
			return fmt.Errorf("methodology seed: %q is not a tunable surface", surface)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO harness.methodology_versions (surface, version, content, note, created_by, active)
			SELECT $1, 1, $2, 'compiled default', 'boot', true
			WHERE NOT EXISTS (SELECT 1 FROM harness.methodology_versions WHERE surface = $1)`,
			surface, defaults[surface]); err != nil {
			return fmt.Errorf("seed methodology %s: %w", surface, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit methodology seed: %w", err)
	}
	return nil
}

// Active returns the active version of one surface.
func (s *Methodology) Active(ctx context.Context, surface string) (MethodologyVersion, error) {
	if s == nil {
		return MethodologyVersion{}, errors.New("methodology store: postgres not configured")
	}
	return scanMethodology(s.pool.QueryRow(ctx, `SELECT `+methodologyColumns+`
		FROM harness.methodology_versions WHERE surface = $1 AND active`, surface))
}

// ActiveAll returns the active version of every surface, by surface.
func (s *Methodology) ActiveAll(ctx context.Context) (map[string]MethodologyVersion, error) {
	if s == nil {
		return nil, errors.New("methodology store: postgres not configured")
	}
	rows, err := s.pool.Query(ctx, `SELECT `+methodologyColumns+`
		FROM harness.methodology_versions WHERE active ORDER BY surface`)
	if err != nil {
		return nil, fmt.Errorf("read active methodology: %w", err)
	}
	defer rows.Close()
	out := map[string]MethodologyVersion{}
	for rows.Next() {
		v, err := scanMethodology(rows)
		if err != nil {
			return nil, fmt.Errorf("scan active methodology: %w", err)
		}
		out[v.Surface] = v
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read active methodology: %w", err)
	}
	return out, nil
}

// History returns every version of a surface, newest first.
func (s *Methodology) History(ctx context.Context, surface string) ([]MethodologyVersion, error) {
	if s == nil {
		return nil, errors.New("methodology store: postgres not configured")
	}
	rows, err := s.pool.Query(ctx, `SELECT `+methodologyColumns+`
		FROM harness.methodology_versions WHERE surface = $1 ORDER BY version DESC`, surface)
	if err != nil {
		return nil, fmt.Errorf("read methodology history: %w", err)
	}
	defer rows.Close()
	var out []MethodologyVersion
	for rows.Next() {
		v, err := scanMethodology(rows)
		if err != nil {
			return nil, fmt.Errorf("scan methodology history: %w", err)
		}
		out = append(out, v)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("read methodology history: %w", err)
	}
	return out, nil
}

// Adopt writes a new active version of a surface inside tx: the current active
// version becomes inactive and the new content becomes version+1. It returns
// the new version.
func (s *Methodology) Adopt(ctx context.Context, tx pgx.Tx, surface string, content json.RawMessage, note, by string, signoffID int64) (MethodologyVersion, error) {
	if s == nil {
		return MethodologyVersion{}, errors.New("methodology store: postgres not configured")
	}
	if tx == nil {
		return MethodologyVersion{}, errors.New("methodology adopt: a transaction is required")
	}
	if !learning.Tunable(surface) {
		return MethodologyVersion{}, fmt.Errorf("methodology adopt: %q is not a tunable surface", surface)
	}
	if len(content) == 0 {
		return MethodologyVersion{}, errors.New("methodology adopt: content is required")
	}
	var current int
	if err := tx.QueryRow(ctx, `SELECT version FROM harness.methodology_versions
		WHERE surface = $1 AND active FOR UPDATE`, surface).Scan(&current); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MethodologyVersion{}, fmt.Errorf("methodology %s %w", surface, ErrNotFound)
		}
		return MethodologyVersion{}, fmt.Errorf("lock active methodology %s: %w", surface, err)
	}
	if _, err := tx.Exec(ctx, `UPDATE harness.methodology_versions SET active = false
		WHERE surface = $1 AND active`, surface); err != nil {
		return MethodologyVersion{}, fmt.Errorf("deactivate methodology %s v%d: %w", surface, current, err)
	}
	return scanMethodology(tx.QueryRow(ctx, `
		INSERT INTO harness.methodology_versions
			(surface, version, content, note, created_by, signoff_id, adopted_at, active)
		VALUES ($1, $2, $3, $4, $5, NULLIF($6::bigint, 0), now(), true)
		RETURNING `+methodologyColumns,
		surface, current+1, content, note, by, signoffID))
}

// Rollback activates an earlier version of a surface inside tx and returns it.
// The version it replaces stays in the history, inactive.
func (s *Methodology) Rollback(ctx context.Context, tx pgx.Tx, surface string, toVersion int) (MethodologyVersion, error) {
	if s == nil {
		return MethodologyVersion{}, errors.New("methodology store: postgres not configured")
	}
	if tx == nil {
		return MethodologyVersion{}, errors.New("methodology rollback: a transaction is required")
	}
	if _, err := tx.Exec(ctx, `UPDATE harness.methodology_versions SET active = false
		WHERE surface = $1 AND active`, surface); err != nil {
		return MethodologyVersion{}, fmt.Errorf("deactivate methodology %s: %w", surface, err)
	}
	v, err := scanMethodology(tx.QueryRow(ctx, `UPDATE harness.methodology_versions
		SET active = true WHERE surface = $1 AND version = $2 RETURNING `+methodologyColumns, surface, toVersion))
	if errors.Is(err, pgx.ErrNoRows) {
		return MethodologyVersion{}, fmt.Errorf("methodology %s v%d %w", surface, toVersion, ErrNotFound)
	}
	if err != nil {
		return MethodologyVersion{}, fmt.Errorf("rollback methodology %s to v%d: %w", surface, toVersion, err)
	}
	return v, nil
}

func scanMethodology(row pgx.Row) (MethodologyVersion, error) {
	var v MethodologyVersion
	var content []byte
	if err := row.Scan(&v.ID, &v.Surface, &v.Version, &content, &v.Note, &v.CreatedBy,
		&v.SignoffID, &v.AdoptedAt, &v.CreatedAt, &v.Active); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return MethodologyVersion{}, ErrNotFound
		}
		return MethodologyVersion{}, fmt.Errorf("read methodology version: %w", err)
	}
	v.Content = content
	return v, nil
}

// LessonStatuses a lesson may have.
const (
	LessonCandidate  = "candidate"
	LessonProposed   = "proposed"
	LessonAdopted    = "adopted"
	LessonRejected   = "rejected"
	LessonRolledBack = "rolled_back"
)

// Adoption budget: at most this many adoptions in the trailing window.
const (
	AdoptionBudget       = 5
	AdoptionBudgetWindow = 24 * time.Hour
)

// ErrLearningOff is returned when the loop is disabled on this deployment.
var ErrLearningOff = errors.New("learning is off (set HARNESS_LEARNING=on)")
