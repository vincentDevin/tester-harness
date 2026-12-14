package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/roe"
)

// Deviations reads what the gate needs to apply a deviation policy: the
// policy of a signed Rules of Engagement version, and how many deviations
// were approved under it.
type Deviations struct{ pool *Pool }

var errDeviationsUnconfigured = errors.New("deviations: postgres not configured")

// NewDeviations returns the reader, or nil without a pool.
func NewDeviations(pool *Pool) *Deviations {
	if pool == nil {
		return nil
	}
	return &Deviations{pool: pool}
}

// Policy is the deviation policy of RoE version roeID.
func (d *Deviations) Policy(ctx context.Context, roeID int64) (roe.DeviationPolicy, error) {
	if d == nil {
		return roe.DeviationPolicy{}, errDeviationsUnconfigured
	}
	return deviationPolicy(ctx, d.pool, roeID)
}

func deviationPolicy(ctx context.Context, q rowQuerier, roeID int64) (roe.DeviationPolicy, error) {
	var doc []byte
	err := q.QueryRow(ctx, `SELECT document FROM harness.roe_documents WHERE id = $1`, roeID).Scan(&doc)
	if errors.Is(err, pgx.ErrNoRows) {
		return roe.DeviationPolicy{}, fmt.Errorf("rules of engagement %d %w", roeID, ErrNotFound)
	}
	if err != nil {
		return roe.DeviationPolicy{}, fmt.Errorf("load rules of engagement %d: %w", roeID, err)
	}
	parsed, err := roe.Parse(doc)
	if err != nil {
		return roe.DeviationPolicy{}, err
	}
	return parsed.DeviationPolicy(), nil
}

// Approved counts the deviations approved under RoE version roeID.
func (d *Deviations) Approved(ctx context.Context, roeID int64) (int, error) {
	if d == nil {
		return 0, errDeviationsUnconfigured
	}
	return approvedDeviations(ctx, d.pool, roeID)
}

func approvedDeviations(ctx context.Context, q rowQuerier, roeID int64) (int, error) {
	var n int
	if err := q.QueryRow(ctx, `SELECT count(*) FROM harness.approval_requests
		WHERE roe_id = $1 AND deviation <> '' AND status = $2`, roeID, ApprovalApproved).Scan(&n); err != nil {
		return 0, fmt.Errorf("count approved deviations: %w", err)
	}
	return n, nil
}

// deviationBudget reads, inside an approval's transaction, the budget its
// decision draws on.
func deviationBudget(ctx context.Context, q rowQuerier, roeID int64) (DeviationBudget, error) {
	p, err := deviationPolicy(ctx, q, roeID)
	if err != nil {
		return DeviationBudget{}, err
	}
	n, err := approvedDeviations(ctx, q, roeID)
	return DeviationBudget{Approved: n, Max: p.MaxApproved}, err
}

// Budget is how many deviations were approved under RoE version roeID, its
// cap (0 for none), and the policy it was read from.
func (d *Deviations) Budget(ctx context.Context, roeID int64) (approved int, p roe.DeviationPolicy, err error) {
	if p, err = d.Policy(ctx, roeID); err != nil {
		return 0, p, err
	}
	approved, err = d.Approved(ctx, roeID)
	return approved, p, err
}

// ForEngagement is the engagement's approved deviations, oldest first.
func (d *Deviations) ForEngagement(ctx context.Context, engagementID int64) ([]ApprovalRequest, error) {
	if d == nil {
		return nil, errDeviationsUnconfigured
	}
	return collect(ctx, d.pool, "list deviations", scanApproval, `SELECT `+approvalColumns+` FROM harness.approval_requests
		WHERE engagement_id = $1 AND deviation <> '' AND status = $2 ORDER BY decided_at, id`, engagementID, ApprovalApproved)
}

// NewDeviationsFor reads deviations through the RoE store's pool.
func NewDeviationsFor(r *RoEs) *Deviations {
	if r == nil {
		return nil
	}
	return &Deviations{pool: r.pool}
}
