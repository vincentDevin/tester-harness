package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"tester-harness/internal/assets"
)

// AssetsByOperator marks classes the operator declared directly; a signed
// RoE's are marked roe:<id>.
const AssetsByOperator = "operator"

// AssetClass is a stored asset class: an engagement's own, or a target's,
// which holds for every engagement on that target.
type AssetClass struct {
	ID           int64         `json:"id"`
	EngagementID *int64        `json:"engagement_id,omitempty"`
	TargetID     uuid.NullUUID `json:"target_id"`
	assets.Class
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

// AssetClasses stores operator-declared asset classes.
type AssetClasses struct{ pool *Pool }

// NewAssetClasses returns the store, or nil without a pool.
func NewAssetClasses(pool *Pool) *AssetClasses {
	if pool == nil {
		return nil
	}
	return &AssetClasses{pool: pool}
}

var errAssetClassesUnconfigured = errors.New("asset classes store: postgres not configured")

const assetClassColumns = `id, engagement_id, target_id, match, criticality, data_classes, availability_sensitive, note, created_by, created_at, updated_at`

func scanAssetClass(row pgx.Row) (AssetClass, error) {
	var (
		c     AssetClass
		match []byte
		crit  string
	)
	if err := row.Scan(&c.ID, &c.EngagementID, &c.TargetID, &match, &crit, &c.DataClasses,
		&c.AvailabilitySensitive, &c.Note, &c.CreatedBy, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return c, err
	}
	c.Criticality = assets.Criticality(crit)
	if err := json.Unmarshal(match, &c.Match); err != nil {
		return c, fmt.Errorf("asset class %d match: %w", c.ID, err)
	}
	return c, nil
}

func scanAssetClasses(rows pgx.Rows) ([]AssetClass, error) {
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (AssetClass, error) { return scanAssetClass(row) })
}

// ForEngagement is every class in force for the engagement: its own, then
// its target's.
func (s *AssetClasses) ForEngagement(ctx context.Context, engagementID int64) ([]AssetClass, error) {
	if s == nil {
		return nil, errAssetClassesUnconfigured
	}
	return classesOfEngagement(ctx, s.pool, engagementID)
}

// classesOfEngagement is ForEngagement, read from the pool or a transaction.
func classesOfEngagement(ctx context.Context, q dbtx, engagementID int64) ([]AssetClass, error) {
	var target uuid.NullUUID
	err := q.QueryRow(ctx, `SELECT target_id FROM harness.engagements WHERE id = $1`, engagementID).Scan(&target)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("engagement %d %w", engagementID, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("load engagement %d: %w", engagementID, err)
	}
	return collect(ctx, q, fmt.Sprintf("asset classes of engagement %d", engagementID), scanAssetClass,
		`SELECT `+assetClassColumns+` FROM harness.asset_classes
		WHERE engagement_id = $1 OR (target_id IS NOT NULL AND target_id = $2)
		ORDER BY engagement_id NULLS LAST, id`, engagementID, target)
}

// ForTarget is the target's own classes.
func (s *AssetClasses) ForTarget(ctx context.Context, targetID uuid.UUID) ([]AssetClass, error) {
	if s == nil {
		return nil, errAssetClassesUnconfigured
	}
	return classesOfTarget(ctx, s.pool, targetID)
}

// classesOfTarget is ForTarget, read from the pool or a transaction.
func classesOfTarget(ctx context.Context, q dbtx, targetID uuid.UUID) ([]AssetClass, error) {
	if err := targetExists(ctx, q, targetID); err != nil {
		return nil, err
	}
	return collect(ctx, q, fmt.Sprintf("asset classes of target %s", targetID), scanAssetClass,
		`SELECT `+assetClassColumns+` FROM harness.asset_classes WHERE target_id = $1 ORDER BY id`, targetID)
}

func targetExists(ctx context.Context, q rowQuerier, id uuid.UUID) error {
	var one int
	err := q.QueryRow(ctx, `SELECT 1 FROM harness.targets WHERE id = $1 AND deleted_at IS NULL`, id).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("target %s %w", id, ErrNotFound)
	}
	if err != nil {
		return fmt.Errorf("load target %s: %w", id, err)
	}
	return nil
}

// ReplaceForEngagement swaps the engagement's operator-declared classes for
// classes. Those a signed RoE installed change only with the RoE.
func (s *AssetClasses) ReplaceForEngagement(ctx context.Context, engagementID int64, classes []assets.Class) ([]AssetClass, error) {
	if s == nil {
		return nil, errAssetClassesUnconfigured
	}
	if err := validateClasses(classes); err != nil {
		return nil, err
	}
	return s.replace(ctx, func(tx pgx.Tx) error {
		_, err := lockOpenEngagement(ctx, tx, engagementID)
		return err
	}, func(tx pgx.Tx) ([]AssetClass, error) {
		return classesOfEngagement(ctx, tx, engagementID)
	}, &engagementID, nil, classes)
}

// ReplaceForTarget swaps the target's operator-declared classes for classes.
func (s *AssetClasses) ReplaceForTarget(ctx context.Context, targetID uuid.UUID, classes []assets.Class) ([]AssetClass, error) {
	if s == nil {
		return nil, errAssetClassesUnconfigured
	}
	if err := validateClasses(classes); err != nil {
		return nil, err
	}
	return s.replace(ctx, func(tx pgx.Tx) error {
		return targetExists(ctx, tx, targetID)
	}, func(tx pgx.Tx) ([]AssetClass, error) {
		return classesOfTarget(ctx, tx, targetID)
	}, nil, &targetID, classes)
}

// replace swaps the operator's classes of one owner, the engagement or the
// target, for classes, in one transaction after check, and returns what read
// finds in force before it commits.
func (s *AssetClasses) replace(ctx context.Context, check func(pgx.Tx) error, read func(pgx.Tx) ([]AssetClass, error),
	engagementID *int64, targetID *uuid.UUID, classes []assets.Class) ([]AssetClass, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, fmt.Errorf("begin asset classes: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := check(tx); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM harness.asset_classes
		WHERE (engagement_id = $1 OR target_id = $2) AND created_by = $3`, engagementID, targetID, AssetsByOperator); err != nil {
		return nil, fmt.Errorf("remove asset classes: %w", err)
	}
	if err := insertClasses(ctx, tx, engagementID, targetID, classes, AssetsByOperator); err != nil {
		return nil, err
	}
	out, err := read(tx)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, fmt.Errorf("commit asset classes: %w", err)
	}
	return out, nil
}

func insertClasses(ctx context.Context, tx pgx.Tx, engagementID *int64, targetID *uuid.UUID, classes []assets.Class, by string) error {
	for _, c := range classes {
		match, err := json.Marshal(c.Match)
		if err != nil {
			return fmt.Errorf("asset class match: %w", err)
		}
		dc := c.DataClasses
		if dc == nil {
			dc = []string{}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO harness.asset_classes
			(engagement_id, target_id, match, criticality, data_classes, availability_sensitive, note, created_by)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
			engagementID, targetID, match, string(c.Criticality), dc, c.AvailabilitySensitive, c.Note, by); err != nil {
			return fmt.Errorf("insert asset class: %w", err)
		}
	}
	return nil
}

func validateClasses(classes []assets.Class) error {
	for i, c := range classes {
		if err := c.Validate(); err != nil {
			return fmt.Errorf("%w: asset class %d: %w", ErrInvalidAssetClass, i+1, err)
		}
	}
	return nil
}

// ErrInvalidAssetClass is a class that cannot be declared.
var ErrInvalidAssetClass = errors.New("invalid asset class")

// Classes is the plain classes of rows, for assets.Resolve.
func Classes(rows []AssetClass) []assets.Class {
	out := make([]assets.Class, len(rows))
	for i, r := range rows {
		out[i] = r.Class
	}
	return out
}
