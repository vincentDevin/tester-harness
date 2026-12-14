package postgres

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/roe"
	"tester-harness/internal/subject"
)

// SignoffKindRoE is the statement kind of an RoE sign-off.
const SignoffKindRoE = "roe"

// RoESubject is what an RoE sign-off statement approves.
type RoESubject = subject.RoE

// PrepareRoESignoffInput asks for the statement an operator signs to put an
// engagement's open draft in force.
type PrepareRoESignoffInput struct {
	EngagementID int64
	Operator     string
	KeyID        string
	Attestation  string
	// At is the statement's issued_at; zero means now.
	At time.Time
}

// PrepareSignoff builds the statement that signs the engagement's open draft
// as it is now. It stores nothing: the signed statement is checked again,
// against the then-locked draft, by Sign.
func (s *RoEs) PrepareSignoff(ctx context.Context, in PrepareRoESignoffInput) (PreparedSignoff, error) {
	if s == nil {
		return PreparedSignoff{}, errRoEsUnconfigured
	}
	if strings.TrimSpace(in.Attestation) == "" {
		return PreparedSignoff{}, fmt.Errorf("%w: a sign-off needs an attestation", roe.ErrInvalid)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PreparedSignoff{}, fmt.Errorf("begin RoE sign-off prepare: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	eng, err := lockOpenEngagement(ctx, tx, in.EngagementID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	draft, doc, hash, err := loadDraftToSign(ctx, tx, in.EngagementID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	authSHA, err := authorizationDigest(ctx, tx, eng)
	if err != nil {
		return PreparedSignoff{}, err
	}
	p, err := prepareStatement(ctx, tx, s.operators, statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: in.Attestation, Kind: SignoffKindRoE,
		EngagementID: in.EngagementID, At: in.At,
		Subject: RoESubject{RoEID: draft.ID, Version: draft.Version, ContentHash: hash, AuthorizationSHA256: authSHA},
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("Rules of Engagement v%d of engagement %d (content sha256 %s), signed by %s with key %s",
		draft.Version, in.EngagementID, hash, p.Statement.Operator, p.Statement.KeyID)
	if authSHA != "" {
		p.Summary += fmt.Sprintf(", under authorization sha256 %s", authSHA)
	}
	if len(doc.PermittedDangerousClasses) > 0 {
		p.Summary += ", permits dangerous classes " + strings.Join(doc.PermittedDangerousClasses, ", ")
	}
	return p, nil
}

// authorizationDigest is the sha256 of the authorization attached to the
// engagement, or "" when none is attached.
func authorizationDigest(ctx context.Context, tx pgx.Tx, eng lockedEngagement) (string, error) {
	if eng.authorizationID == nil {
		return "", nil
	}
	var digest string
	if err := tx.QueryRow(ctx, `SELECT document_sha256 FROM harness.authorizations WHERE id = $1`, *eng.authorizationID).Scan(&digest); err != nil {
		return "", fmt.Errorf("load authorization %d: %w", *eng.authorizationID, err)
	}
	return digest, nil
}
