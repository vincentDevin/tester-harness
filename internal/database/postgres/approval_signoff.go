package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/subject"
)

// SignoffKindApproval is the statement kind of a signed decision on a held
// action. A deviation is an approval whose subject names its category.
const SignoffKindApproval = "approval"

// Signed decisions.
const (
	DecisionApprove = "approve"
	DecisionDeny    = "deny"
)

// ApprovalSubject is what an operator signs to decide a held action: this
// request, this tool, these (masked) arguments, this decision.
type ApprovalSubject = subject.Approval

func approvalSubject(req ApprovalRequest, decision string) (ApprovalSubject, error) {
	return subject.NewApproval(req.ID, req.ToolName, req.Args, decision, req.Deviation)
}

func decisionWord(approved bool) string {
	if approved {
		return DecisionApprove
	}
	return DecisionDeny
}

// PrepareDecisionInput asks for the statement an operator signs to decide a
// held action.
type PrepareDecisionInput struct {
	ApprovalID int64
	Operator   string
	KeyID      string
	Approved   bool
	Note       string
	// At is the statement's issued_at; zero means now.
	At time.Time
}

// PrepareDecision builds the statement that decides a pending request. It
// stores nothing; DecideSigned checks the signed statement against the
// request as it then stands.
func (a *Approvals) PrepareDecision(ctx context.Context, in PrepareDecisionInput) (PreparedSignoff, error) {
	if a == nil {
		return PreparedSignoff{}, errors.New("approvals store: postgres not configured")
	}
	req, err := a.Get(ctx, in.ApprovalID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	if !req.Pending() || !time.Now().Before(req.ExpiresAt) {
		return PreparedSignoff{}, fmt.Errorf("approval request %d is no longer pending: %w", req.ID, ErrApprovalClosed)
	}
	subject, err := approvalSubject(req, decisionWord(in.Approved))
	if err != nil {
		return PreparedSignoff{}, err
	}
	attestation := strings.TrimSpace(in.Note)
	if attestation == "" {
		attestation = fmt.Sprintf("%s approval request #%d", subject.Decision, req.ID)
	}
	p, err := prepareStatement(ctx, a.pool, a.operators, statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: attestation, Kind: SignoffKindApproval,
		EngagementID: req.EngagementID, Subject: subject, At: in.At,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("%s approval request #%d (%s on engagement %d, arguments sha256 %s), signed by %s with key %s",
		strings.ToUpper(subject.Decision[:1])+subject.Decision[1:], req.ID, req.ToolName, req.EngagementID,
		subject.ArgsSHA256, p.Statement.Operator, p.Statement.KeyID)
	return p, nil
}

// signedDecision reads the decision an envelope's statement claims, before it
// is verified: the expected subject is the stored request plus that decision,
// and verifySignoff then checks the signature covers exactly that.
func signedDecision(env attest.Envelope) (string, error) {
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return "", fmt.Errorf("%w: payload is not base64", ErrSignoffRefused)
	}
	stmt, err := attest.ParseStatement(payload)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrSignoffRefused, err)
	}
	var subject struct {
		Decision string `json:"decision"`
	}
	_ = json.NewDecoder(bytes.NewReader(stmt.Subject)).Decode(&subject)
	if subject.Decision != DecisionApprove && subject.Decision != DecisionDeny {
		return "", fmt.Errorf("%w: the statement decides %q, not approve or deny", ErrSignoffRefused, subject.Decision)
	}
	return subject.Decision, nil
}

// DecideSigned decides a pending request with an operator's signed
// statement, in one transaction with the stored sign-off. The decider is the
// verified operator and the note is the statement's attestation.
func (a *Approvals) DecideSigned(ctx context.Context, id int64, env attest.Envelope, at time.Time) (ApprovalRequest, error) {
	if a == nil {
		return ApprovalRequest{}, errors.New("approvals store: postgres not configured")
	}
	if at.IsZero() {
		at = time.Now()
	}
	decision, err := signedDecision(env)
	if err != nil {
		return ApprovalRequest{}, err
	}
	tx, err := a.pool.Begin(ctx)
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("begin signed decision: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	req, err := scanApproval(tx.QueryRow(ctx, `SELECT `+approvalColumns+` FROM harness.approval_requests WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return ApprovalRequest{}, fmt.Errorf("approval request %d %w", id, ErrNotFound)
	}
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("lock approval request %d: %w", id, err)
	}
	if !req.Pending() || !at.Before(req.ExpiresAt) {
		_ = tx.Rollback(ctx)
		if req.Pending() {
			if _, _, err := a.expire(ctx, id); err != nil {
				return ApprovalRequest{}, err
			}
			req.Status = ApprovalExpired
		}
		return ApprovalRequest{}, fmt.Errorf("approval request %d is already %s: %w", id, req.Status, ErrApprovalClosed)
	}
	want, err := approvalSubject(req, decision)
	if err != nil {
		return ApprovalRequest{}, err
	}
	v, err := verifySignoff(ctx, tx, env, SignoffKindApproval, req.EngagementID, want, at)
	if err != nil {
		return ApprovalRequest{}, err
	}
	if ex := req.ExcludedOperatorID; ex != nil && *ex == v.operator.ID {
		return ApprovalRequest{}, fmt.Errorf("%w: %s signed the rules of engagement this action falls under, so another operator must decide it",
			ErrSignoffRefused, v.operator.Handle)
	}
	if by := req.RequestedByOperatorID; by != nil && *by == v.operator.ID && req.Strict() {
		return ApprovalRequest{}, fmt.Errorf("%w: %s asked for this action, so another operator must decide it",
			ErrSignoffRefused, v.operator.Handle)
	}
	if req.Strict() {
		return a.recordDecision(ctx, tx, req, v, env, decision == DecisionApprove)
	}
	row, err := v.input(env)
	if err != nil {
		return ApprovalRequest{}, err
	}
	sf, err := a.signoffs.Insert(ctx, tx, row)
	if err != nil {
		return ApprovalRequest{}, err
	}
	status := ApprovalDenied
	if decision == DecisionApprove {
		status = ApprovalApproved
	}
	decided, err := scanApproval(tx.QueryRow(ctx, `UPDATE harness.approval_requests
		SET status = $2, decided_by = $3, decision_note = NULLIF($4, ''), decided_at = now(), decision_signoff_id = $5
		WHERE id = $1 RETURNING `+approvalColumns,
		id, status, v.operator.Handle, strings.TrimSpace(v.statement.Attestation), sf.ID))
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("decide approval request %d: %w", id, err)
	}
	if err := a.commitAudited(ctx, tx, approvalChange{ApprovalChangeDecided, decided}); err != nil {
		return ApprovalRequest{}, err
	}
	return decided, nil
}
