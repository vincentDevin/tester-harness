package postgres

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"tester-harness/internal/intercept"
)

// InterceptRules stores the operator's allow/ask/deny rules. Built-in rules
// are seeded by migration only; Create never makes one.
type InterceptRules struct {
	pool *Pool
}

func NewInterceptRules(pool *Pool) *InterceptRules {
	if pool == nil {
		return nil
	}
	return &InterceptRules{pool: pool}
}

var errInterceptRulesUnconfigured = errors.New("intercept rules store: postgres not configured")

const (
	interceptRuleCols = `id, name, enabled, priority, engagement_id, match_type, pattern,
		action, reason, built_in, created_by, created_at, updated_at`
	interceptRuleOrder = ` ORDER BY priority, (engagement_id IS NULL), id`
)

// Create validates and stores r. ID, BuiltIn and timestamps are ignored.
func (s *InterceptRules) Create(ctx context.Context, r intercept.Rule) (intercept.Rule, error) {
	if s == nil {
		return intercept.Rule{}, errInterceptRulesUnconfigured
	}
	if err := r.Validate(); err != nil {
		return intercept.Rule{}, err
	}
	q := `INSERT INTO harness.intercept_rules
			(name, enabled, priority, engagement_id, match_type, pattern, action, reason, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING ` + interceptRuleCols
	out, err := scanInterceptRule(s.pool.QueryRow(ctx, q, r.Name, r.Enabled, r.Priority,
		r.EngagementID, string(r.MatchType), r.Pattern, string(r.Action), r.Reason, r.CreatedBy))
	if err != nil {
		return intercept.Rule{}, interceptWriteErr("insert", r, err)
	}
	return out, nil
}

// Update validates r and replaces the editable fields of rule id. BuiltIn and
// CreatedBy are kept.
func (s *InterceptRules) Update(ctx context.Context, id int64, r intercept.Rule) (intercept.Rule, error) {
	if s == nil {
		return intercept.Rule{}, errInterceptRulesUnconfigured
	}
	if err := r.Validate(); err != nil {
		return intercept.Rule{}, err
	}
	q := `UPDATE harness.intercept_rules
		SET name = $2, enabled = $3, priority = $4, engagement_id = $5,
		    match_type = $6, pattern = $7, action = $8, reason = $9, updated_at = now()
		WHERE id = $1
		RETURNING ` + interceptRuleCols
	out, err := scanInterceptRule(s.pool.QueryRow(ctx, q, id, r.Name, r.Enabled, r.Priority,
		r.EngagementID, string(r.MatchType), r.Pattern, string(r.Action), r.Reason))
	if errors.Is(err, pgx.ErrNoRows) {
		return intercept.Rule{}, fmt.Errorf("intercept rule %d %w", id, ErrNotFound)
	}
	if err != nil {
		return intercept.Rule{}, interceptWriteErr("update", r, err)
	}
	return out, nil
}

func (s *InterceptRules) Delete(ctx context.Context, id int64) error {
	if s == nil {
		return errInterceptRulesUnconfigured
	}
	tag, err := s.pool.Exec(ctx, `DELETE FROM harness.intercept_rules WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete intercept rule: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("intercept rule %d %w", id, ErrNotFound)
	}
	return nil
}

func (s *InterceptRules) Get(ctx context.Context, id int64) (intercept.Rule, error) {
	if s == nil {
		return intercept.Rule{}, errInterceptRulesUnconfigured
	}
	out, err := scanInterceptRule(s.pool.QueryRow(ctx,
		`SELECT `+interceptRuleCols+` FROM harness.intercept_rules WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return intercept.Rule{}, fmt.Errorf("intercept rule %d %w", id, ErrNotFound)
	}
	if err != nil {
		return intercept.Rule{}, fmt.Errorf("get intercept rule: %w", err)
	}
	return out, nil
}

// List returns every rule, enabled or not, in evaluation order.
func (s *InterceptRules) List(ctx context.Context) ([]intercept.Rule, error) {
	if s == nil {
		return nil, errInterceptRulesUnconfigured
	}
	return s.query(ctx, `SELECT `+interceptRuleCols+` FROM harness.intercept_rules`+interceptRuleOrder)
}

// Active returns the enabled rules that apply to engagementID, global ones
// included, in evaluation order.
func (s *InterceptRules) Active(ctx context.Context, engagementID int64) ([]intercept.Rule, error) {
	if s == nil {
		return nil, errInterceptRulesUnconfigured
	}
	return s.query(ctx, `SELECT `+interceptRuleCols+` FROM harness.intercept_rules
		WHERE enabled AND (engagement_id IS NULL OR engagement_id = $1)`+interceptRuleOrder, engagementID)
}

func (s *InterceptRules) query(ctx context.Context, q string, args ...any) ([]intercept.Rule, error) {
	return collect(ctx, s.pool, "list intercept rules", scanInterceptRule, q, args...)
}

func scanInterceptRule(row pgx.Row) (intercept.Rule, error) {
	var r intercept.Rule
	var matchType, action string
	err := row.Scan(&r.ID, &r.Name, &r.Enabled, &r.Priority, &r.EngagementID, &matchType,
		&r.Pattern, &action, &r.Reason, &r.BuiltIn, &r.CreatedBy, &r.CreatedAt, &r.UpdatedAt)
	r.MatchType, r.Action = intercept.MatchType(matchType), intercept.Action(action)
	return r, err
}

// interceptWriteErr reports a missing engagement as a validation failure.
func interceptWriteErr(op string, r intercept.Rule, err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23503" && r.EngagementID != nil {
		return fmt.Errorf("%w: engagement %d does not exist", intercept.ErrInvalid, *r.EngagementID)
	}
	return fmt.Errorf("%s intercept rule: %w", op, err)
}
