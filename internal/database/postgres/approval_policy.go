package postgres

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/roe"
)

// approvalPolicy is who must approve a call to tool held under RoE version
// roeID: how many distinct operators, and the signer to exclude when the
// version separates duties. Without a signed RoE, or a policy covering the
// tool, any one operator decides.
func (a *Approvals) approvalPolicy(ctx context.Context, roeID int64, tool string) (int, *int64, error) {
	if roeID == 0 {
		return 1, nil, nil
	}
	var (
		doc    []byte
		signer *int64
	)
	err := a.pool.QueryRow(ctx, `SELECT r.document, s.operator_id FROM harness.roe_documents r
		LEFT JOIN harness.signoffs s ON s.id = r.signoff_id WHERE r.id = $1`, roeID).Scan(&doc, &signer)
	if err != nil {
		return 0, nil, fmt.Errorf("load the approval policy of rules of engagement %d: %w", roeID, err)
	}
	parsed, err := roe.Parse(doc)
	if err != nil {
		return 0, nil, fmt.Errorf("rules of engagement %d: %w", roeID, err)
	}
	p := parsed.Approvals
	if p == nil || !p.Covers(tool) {
		return 1, nil, nil
	}
	if !p.SeparationOfDuties {
		signer = nil
	}
	return p.Required(), signer, nil
}

// eligibleApprovers counts the enabled operators with an active key, leaving
// out excluded: who could decide a request under a strict policy.
func eligibleApprovers(ctx context.Context, q rowQuerier, excluded int64) (int, error) {
	var n int
	if err := q.QueryRow(ctx, `SELECT count(DISTINCT o.id) FROM harness.operators o
		JOIN harness.operator_keys k ON k.operator_id = o.id
		WHERE k.revoked_at IS NULL AND o.disabled_at IS NULL AND o.id <> $1`, excluded).Scan(&n); err != nil {
		return 0, fmt.Errorf("count eligible approvers: %w", err)
	}
	return n, nil
}

// approvalsSignable refuses an RoE whose approval policy nobody could meet:
// a strict policy needs a signed RoE (the signer is who it excludes) and
// enough eligible operators besides.
func approvalsSignable(ctx context.Context, tx pgx.Tx, doc roe.Document, signer *int64) error {
	p := doc.Approvals
	if p == nil || !p.Strict() {
		return nil
	}
	if signer == nil {
		return fmt.Errorf("%w: an approvals clause that separates duties or sets a quorum needs the rules signed with an operator key", roe.ErrInvalid)
	}
	excluded, besides := int64(0), ""
	if p.SeparationOfDuties {
		excluded, besides = *signer, " besides the signer"
	}
	n, err := eligibleApprovers(ctx, tx, excluded)
	if err != nil {
		return err
	}
	if n < p.Required() {
		return fmt.Errorf("%w: the approvals clause needs %d operators with an active key%s, and %d are enrolled",
			roe.ErrInvalid, p.Required(), besides, n)
	}
	return nil
}

// recordDecision stores one operator's verified decision on a request that
// separates duties, and resolves it: a denial denies it at once; approvals
// from RequiredApprovals distinct operators approve it; until then it stays
// pending. An operator decides a request once.
func (a *Approvals) recordDecision(ctx context.Context, tx pgx.Tx, req ApprovalRequest, v verifiedSignoff, env attest.Envelope, approved bool) (ApprovalRequest, error) {
	var already bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM harness.approval_decisions WHERE approval_id = $1 AND operator_id = $2)`,
		req.ID, v.operator.ID).Scan(&already); err != nil {
		return ApprovalRequest{}, fmt.Errorf("check earlier decisions: %w", err)
	}
	if already {
		return ApprovalRequest{}, fmt.Errorf("%w: %s has already decided approval request %d; another operator must", ErrSignoffRefused, v.operator.Handle, req.ID)
	}
	row, err := v.input(env)
	if err != nil {
		return ApprovalRequest{}, err
	}
	sf, err := a.signoffs.Insert(ctx, tx, row)
	if err != nil {
		return ApprovalRequest{}, err
	}
	note := strings.TrimSpace(v.statement.Attestation)
	if _, err := tx.Exec(ctx, `INSERT INTO harness.approval_decisions (approval_id, operator_id, key_id, approved, note, signoff_id)
		VALUES ($1, $2, $3, $4, $5, $6)`, req.ID, v.operator.ID, v.key.KeyID, approved, note, sf.ID); err != nil {
		return ApprovalRequest{}, fmt.Errorf("record decision: %w", err)
	}
	approvers, err := collect(ctx, tx, "count approvals", func(r pgx.Row) (handle string, err error) {
		err = r.Scan(&handle)
		return handle, err
	}, `SELECT o.handle FROM harness.approval_decisions d JOIN harness.operators o ON o.id = d.operator_id
		WHERE d.approval_id = $1 AND d.approved ORDER BY d.id`, req.ID)
	if err != nil {
		return ApprovalRequest{}, err
	}
	status, decidedBy := "", ""
	switch {
	case !approved:
		status, decidedBy = ApprovalDenied, v.operator.Handle
	case len(approvers) >= req.RequiredApprovals:
		status, decidedBy = ApprovalApproved, strings.Join(approvers, ", ")
	}
	if status == "" {
		out, err := scanApproval(tx.QueryRow(ctx, `SELECT `+approvalColumns+` FROM harness.approval_requests WHERE id = $1`, req.ID))
		if err != nil {
			return ApprovalRequest{}, fmt.Errorf("reload approval request %d: %w", req.ID, err)
		}
		if err := a.commitAudited(ctx, tx, approvalChange{ApprovalChangeDecisionRecorded, withDecider(out, v.operator.Handle)}); err != nil {
			return ApprovalRequest{}, err
		}
		return out, nil
	}
	out, err := scanApproval(tx.QueryRow(ctx, `UPDATE harness.approval_requests
		SET status = $2, decided_by = $3, decision_note = NULLIF($4, ''), decided_at = now(), decision_signoff_id = $5
		WHERE id = $1 RETURNING `+approvalColumns, req.ID, status, decidedBy, note, sf.ID))
	if err != nil {
		return ApprovalRequest{}, fmt.Errorf("decide approval request %d: %w", req.ID, err)
	}
	if err := a.commitAudited(ctx, tx, approvalChange{ApprovalChangeDecisionRecorded, withDecider(out, v.operator.Handle)},
		approvalChange{ApprovalChangeDecided, out}); err != nil {
		return ApprovalRequest{}, err
	}
	return out, nil
}

// withDecider names who made the decision just recorded, for its event.
func withDecider(req ApprovalRequest, handle string) ApprovalRequest {
	req.DecidedBy = handle
	return req
}
