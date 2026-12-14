package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/events"
)

type Approvals struct {
	pool      *Pool
	operators *Operators
	signoffs  *Signoffs
	build     ApprovalAudit
	publish   func(events.ActivityEvent)
	timeout   time.Duration
}

// DefaultApprovalTimeout is how long a request waits for a decision unless the
// deployment sets another (SetTimeout).
const DefaultApprovalTimeout = 5 * time.Minute

// ErrApprovalClosed is a decision on a request that is no longer pending.
var ErrApprovalClosed = errors.New("approval request is closed")

// Approval changes, as their records name them.
const (
	ApprovalChangeRequested = "requested"
	ApprovalChangeDecided   = "decided"
	// ApprovalChangeDecisionRecorded is one operator's decision on a request
	// that needs several; the request stays pending.
	ApprovalChangeDecisionRecorded = "decision_recorded"
)

// ApprovalAudit builds the events that record an approval change: a request
// made, one operator's decision, or a terminal state (approved, denied or
// expired). budget is set when a decision approves a deviation from the
// signed Rules of Engagement.
type ApprovalAudit func(change string, req ApprovalRequest, budget *DeviationBudget) []events.ActivityEvent

// DeviationBudget is how many deviations a signed RoE version has had
// approved, this one included, and its cap (0 for none).
type DeviationBudget struct{ Approved, Max int }

// SetAudit installs build, which runs inside each change's transaction with
// its events written there, and publish, which fans the written events out
// after commit. Call it before the store is used.
func (a *Approvals) SetAudit(build ApprovalAudit, publish func(events.ActivityEvent)) {
	if a != nil {
		a.build, a.publish = build, publish
	}
}

type approvalChange struct {
	change string
	req    ApprovalRequest
}

// commitAudited writes the records of changes inside tx, commits, then
// publishes them: a change whose record cannot be written does not happen.
func (a *Approvals) commitAudited(ctx context.Context, tx pgx.Tx, changes ...approvalChange) error {
	var evs []events.ActivityEvent
	for _, c := range changes {
		if a.build == nil {
			break
		}
		var budget *DeviationBudget
		if r := c.req; c.change == ApprovalChangeDecided && r.Status == ApprovalApproved && r.Deviation != "" && r.RoEID != nil {
			b, err := deviationBudget(ctx, tx, *r.RoEID)
			if err != nil {
				return err
			}
			budget = &b
		}
		evs = append(evs, a.build(c.change, c.req, budget)...)
	}
	written, err := recordAudit(ctx, tx, evs)
	if err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit approval change: %w", err)
	}
	for _, ev := range written {
		if a.publish != nil {
			a.publish(ev)
		}
	}
	return nil
}

// SetTimeout sets how long a request made through this store waits for a
// decision. Call it before the store is used.
func (a *Approvals) SetTimeout(d time.Duration) {
	if a != nil && d > 0 {
		a.timeout = d
	}
}

// Timeout is how long a request made through this store waits for a decision.
func (a *Approvals) Timeout() time.Duration {
	if a == nil || a.timeout <= 0 {
		return DefaultApprovalTimeout
	}
	return a.timeout
}

func NewApprovals(pool *Pool) *Approvals {
	if pool == nil {
		return nil
	}
	return &Approvals{pool: pool, operators: NewOperators(pool), signoffs: NewSignoffs(pool)}
}

const (
	ApprovalPending  = "pending"
	ApprovalApproved = "approved"
	ApprovalDenied   = "denied"
	ApprovalExpired  = "expired"
)

type ApprovalRequest struct {
	ID           int64          `json:"id"`
	EngagementID int64          `json:"engagement_id"`
	ToolName     string         `json:"tool_name"`
	Args         map[string]any `json:"args"`
	Reason       string         `json:"reason"`
	Status       string         `json:"status"`
	DecidedBy    string         `json:"decided_by,omitempty"`
	DecisionNote string         `json:"decision_note,omitempty"`
	RequestedAt  time.Time      `json:"requested_at"`
	DecidedAt    *time.Time     `json:"decided_at,omitempty"`
	ExpiresAt    time.Time      `json:"expires_at"`
	// Rule is the gate rule that asked; ConnID the client session held.
	Rule   string `json:"rule,omitempty"`
	ConnID string `json:"conn_id,omitempty"`
	// RoEID and SignoffID name the Rules of Engagement in force when the
	// request was made, and the operator signature that put them in force.
	RoEID     *int64 `json:"roe_id,omitempty"`
	SignoffID *int64 `json:"signoff_id,omitempty"`
	// DecisionSignoffID is the operator signature that decided the request;
	// nil for a typed decision. Assurance is AssuranceSigned or
	// AssuranceAttested once decided, empty before.
	DecisionSignoffID *int64 `json:"decision_signoff_id,omitempty"`
	Assurance         string `json:"assurance,omitempty"`
	// Deviation is the category when the action strays from the signed
	// Rules of Engagement (tool, exploit); empty for an on-script approval.
	Deviation string `json:"deviation,omitempty"`
	// RequiredApprovals is how many distinct operators must approve, and
	// ExcludedOperatorID the operator who may not: the signer of the Rules
	// of Engagement it falls under, when they separate duties.
	RequiredApprovals  int    `json:"required_approvals"`
	ExcludedOperatorID *int64 `json:"excluded_operator_id,omitempty"`
	// RequestedByOperatorID is the operator whose own signed action is held:
	// under a strict policy, they may not decide it either.
	RequestedByOperatorID *int64 `json:"requested_by_operator_id,omitempty"`
	// Approvals is how many distinct operators have approved it so far.
	Approvals int `json:"approvals"`
}

// Strict reports whether only signed decisions by eligible operators can
// decide the request.
func (a ApprovalRequest) Strict() bool { return a.RequiredApprovals > 1 || a.ExcludedOperatorID != nil }

func (a ApprovalRequest) Pending() bool { return a.Status == ApprovalPending }

const approvalColumns = `
	id, engagement_id, tool_name, args, reason, status,
	COALESCE(decided_by, ''), COALESCE(decision_note, ''),
	requested_at, decided_at, expires_at, rule, conn_id, roe_id, signoff_id, decision_signoff_id, deviation,
	required_approvals, excluded_operator_id, requested_by_operator_id,
	(SELECT count(*) FROM harness.approval_decisions d WHERE d.approval_id = approval_requests.id AND d.approved)`

func scanApproval(row pgx.Row) (ApprovalRequest, error) {
	var a ApprovalRequest
	var argsRaw []byte
	if err := row.Scan(
		&a.ID, &a.EngagementID, &a.ToolName, &argsRaw, &a.Reason, &a.Status,
		&a.DecidedBy, &a.DecisionNote, &a.RequestedAt, &a.DecidedAt, &a.ExpiresAt,
		&a.Rule, &a.ConnID, &a.RoEID, &a.SignoffID, &a.DecisionSignoffID, &a.Deviation,
		&a.RequiredApprovals, &a.ExcludedOperatorID, &a.RequestedByOperatorID, &a.Approvals,
	); err != nil {
		return ApprovalRequest{}, err
	}
	switch {
	case a.Status != ApprovalApproved && a.Status != ApprovalDenied:
	case a.DecisionSignoffID != nil:
		a.Assurance = AssuranceSigned
	default:
		a.Assurance = AssuranceAttested
	}
	if len(argsRaw) > 0 {
		_ = json.Unmarshal(argsRaw, &a.Args)
	}
	return a, nil
}

type CreateApprovalInput struct {
	EngagementID int64
	ToolName     string

	Args      map[string]any
	Reason    string
	ExpiresAt time.Time
	// Rule names the gate rule that asked; ConnID the client session held.
	Rule   string
	ConnID string
	// APIKeyID is the client key behind that session.
	APIKeyID string
	// RoEID and SignoffID name the Rules of Engagement in force; zero for none.
	RoEID     int64
	SignoffID int64
	// Deviation is the category of an off-script action; empty otherwise.
	Deviation string
	// ForOperator holds an operator's own action rather than an agent's.
	// RequestedByOperatorID is that operator when they signed it, zero when
	// they gave a name. A strict policy refuses to hold an unsigned one: its
	// sender could not be kept from deciding it.
	ForOperator           bool
	RequestedByOperatorID int64
}

func (a *Approvals) Create(ctx context.Context, in CreateApprovalInput) (ApprovalRequest, error) {
	if a == nil {
		return ApprovalRequest{}, errors.New("approvals store: postgres not configured")
	}
	if in.EngagementID == 0 {
		return ApprovalRequest{}, errors.New("engagement_id is required")
	}
	if strings.TrimSpace(in.ToolName) == "" {
		return ApprovalRequest{}, errors.New("tool_name is required")
	}
	if strings.TrimSpace(in.Reason) == "" {

		return ApprovalRequest{}, errors.New("reason is required: an approval prompt with no stated cause cannot be answered responsibly")
	}
	if in.ExpiresAt.IsZero() {
		return ApprovalRequest{}, errors.New("expires_at is required: a request nobody answers must resolve, not pend forever")
	}

	args := in.Args
	if args == nil {
		args = map[string]any{}
	}
	argsJSON, err := json.Marshal(args)
	if err != nil {
		argsJSON = []byte(`{}`)
	}

	required, excluded, err := a.approvalPolicy(ctx, in.RoEID, in.ToolName)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if in.ForOperator && in.RequestedByOperatorID == 0 && (required > 1 || excluded != nil) {
		return ApprovalRequest{}, fmt.Errorf("%w: the Rules of Engagement separate duties for %s, so an operator's own %s must be signed: "+
			"its sender may not decide it", ErrSignoffRefused, in.ToolName, in.ToolName)
	}
	const q = `
		INSERT INTO harness.approval_requests
			(engagement_id, tool_name, args, reason, expires_at, rule, conn_id, roe_id, signoff_id, deviation,
			 required_approvals, excluded_operator_id, api_key_id, requested_by_operator_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, NULLIF($8, 0), NULLIF($9, 0), $10, $11, $12, NULLIF($13, ''), NULLIF($14, 0))
		RETURNING ` + approvalColumns
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin approval request: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	req, err := scanApproval(tx.QueryRow(ctx, q,
		in.EngagementID, in.ToolName, argsJSON, in.Reason, in.ExpiresAt,
		strings.TrimSpace(in.Rule), in.ConnID, in.RoEID, in.SignoffID, in.Deviation, required, excluded, in.APIKeyID,
		in.RequestedByOperatorID))
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("create approval request: %w", err)
	}
	if err := a.commitAudited(ctx, tx, approvalChange{ApprovalChangeRequested, req}); err != nil {
		return ApprovalRequest{}, err
	}
	return req, nil
}

func (a *Approvals) Get(ctx context.Context, id int64) (ApprovalRequest, error) {
	if a == nil {
		return ApprovalRequest{}, errors.New("approvals store: postgres not configured")
	}
	req, err := scanApproval(a.pool.QueryRow(ctx,
		`SELECT `+approvalColumns+` FROM harness.approval_requests WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ApprovalRequest{}, fmt.Errorf("approval request %d %w", id, ErrNotFound)
		}
		return ApprovalRequest{}, fmt.Errorf("get approval request %d: %w", id, err)
	}
	return req, nil
}

func (a *Approvals) List(ctx context.Context, status string, engagementID int64, limit int) ([]ApprovalRequest, error) {
	if a == nil {
		return nil, errors.New("approvals store: postgres not configured")
	}
	q := `SELECT ` + approvalColumns + ` FROM harness.approval_requests`
	var where []string
	var args []any
	if s := strings.TrimSpace(status); s != "" {
		args = append(args, s)
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	if engagementID != 0 {
		args = append(args, engagementID)
		where = append(where, fmt.Sprintf("engagement_id = $%d", len(args)))
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY requested_at DESC, id DESC"
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}

	return collect(ctx, a.pool, "list approval requests", scanApproval, q, args...)
}

func (a *Approvals) Decide(ctx context.Context, id int64, approved bool, decidedBy, note string) (ApprovalRequest, error) {
	if a == nil {
		return ApprovalRequest{}, errors.New("approvals store: postgres not configured")
	}
	// A request's strictness is fixed when it is created, so reading it first
	// leaves no gap; a read that fails refuses the decision.
	cur, err := a.Get(ctx, id)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if cur.Strict() {
		return ApprovalRequest{}, fmt.Errorf("%w: approval request %d separates duties: decide it with a signed statement by an eligible operator",
			ErrSignoffRefused, id)
	}
	status := ApprovalDenied
	if approved {
		status = ApprovalApproved
	}

	// A request past its deadline is not decided late: it expires.
	const q = `
		UPDATE harness.approval_requests
		SET status = $2, decided_by = NULLIF($3, ''), decision_note = NULLIF($4, ''), decided_at = now()
		WHERE id = $1 AND status = 'pending' AND expires_at > now()
		RETURNING ` + approvalColumns
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin decision: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	req, err := scanApproval(tx.QueryRow(ctx, q, id, status, decidedBy, note))
	if err != nil {
		_ = tx.Rollback(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			existing, gerr := a.Get(ctx, id)
			if gerr != nil {
				return ApprovalRequest{}, gerr
			}
			if existing.Pending() {
				if _, _, err := a.expire(ctx, id); err != nil {
					return ApprovalRequest{}, err
				}
				existing.Status = ApprovalExpired
			}
			return ApprovalRequest{}, fmt.Errorf("approval request %d is already %s: %w", id, existing.Status, ErrApprovalClosed)
		}
		return ApprovalRequest{}, fmt.Errorf("decide approval request %d: %w", id, err)
	}
	if err := a.commitAudited(ctx, tx, approvalChange{ApprovalChangeDecided, req}); err != nil {
		return ApprovalRequest{}, err
	}
	return req, nil
}

// expire moves a still-pending request to expired and reports whether this
// call did so.
func (a *Approvals) expire(ctx context.Context, id int64) (ApprovalRequest, bool, error) {
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return ApprovalRequest{}, false, fmt.Errorf("begin expiry: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	req, err := scanApproval(tx.QueryRow(ctx, `UPDATE harness.approval_requests SET status = 'expired'
		WHERE id = $1 AND status = 'pending' RETURNING `+approvalColumns, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalRequest{}, false, nil
	}
	if err != nil {
		return ApprovalRequest{}, false, fmt.Errorf("expire approval request %d: %w", id, err)
	}
	if err := a.commitAudited(ctx, tx, approvalChange{ApprovalChangeDecided, req}); err != nil {
		return ApprovalRequest{}, false, err
	}
	return req, true, nil
}

func (a *Approvals) ExpireOverdue(ctx context.Context) (int, error) {
	if a == nil {
		return 0, nil
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("begin expiry: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	expired, err := collect(ctx, tx, "expire approval requests", scanApproval, `
		UPDATE harness.approval_requests
		SET status = 'expired'
		WHERE status = 'pending' AND expires_at <= now()
		RETURNING `+approvalColumns)
	if err != nil {
		return 0, err
	}
	changes := make([]approvalChange, 0, len(expired))
	for _, req := range expired {
		changes = append(changes, approvalChange{ApprovalChangeDecided, req})
	}
	if err := a.commitAudited(ctx, tx, changes...); err != nil {
		return 0, err
	}
	return len(changes), nil
}

func (a *Approvals) AwaitDecision(ctx context.Context, id int64, poll time.Duration) (ApprovalRequest, error) {
	if a == nil {
		return ApprovalRequest{}, errors.New("approvals store: postgres not configured")
	}
	if poll <= 0 {
		poll = time.Second
	}
	t := time.NewTicker(poll)
	defer t.Stop()

	for {
		req, err := a.Get(ctx, id)
		if err != nil {
			return ApprovalRequest{}, err
		}
		if !req.Pending() {
			return req, nil
		}
		if !time.Now().Before(req.ExpiresAt) {
			expired, ok, err := a.expire(ctx, id)
			if err != nil {
				return ApprovalRequest{}, err
			}
			if !ok {
				// Decided between the read and the expiry: report that.
				return a.Get(ctx, id)
			}
			return expired, nil
		}

		select {
		case <-ctx.Done():

			return ApprovalRequest{}, ctx.Err()
		case <-t.C:
		}
	}
}
