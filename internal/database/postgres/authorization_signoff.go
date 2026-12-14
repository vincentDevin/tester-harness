package postgres

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/sandbox"
	"tester-harness/internal/subject"
)

// SignoffKindAuthorization is the statement kind of a signed attestation of a
// client authorization.
const SignoffKindAuthorization = "authorization"

var sha256Hex = regexp.MustCompile(`^[0-9a-f]{64}$`)

// AuthorizationSubject is what an operator attests about a client
// authorization: this document, from this client, for this window.
// ScopeSHA256 stays empty until authorizations carry a structured scope.
type AuthorizationSubject = subject.Authorization

func authorizationSubject(digest, client string, from, until *time.Time, scopeSHA string) AuthorizationSubject {
	return subject.NewAuthorization(digest, client, from, until, scopeSHA)
}

// PrepareAuthorizationSignoffInput asks for the statement an operator signs to
// attest a client authorization. The operator hashes the document locally;
// the server never needs the file to prepare.
type PrepareAuthorizationSignoffInput struct {
	Operator       string
	KeyID          string
	Attestation    string
	DocumentSHA256 string
	ClientName     string
	ValidFrom      *time.Time
	ValidUntil     *time.Time
	// Scope, when the upload will carry one, is covered by its digest.
	Scope *sandbox.TargetScope
	// At is the statement's issued_at; zero means now.
	At time.Time
}

// PrepareSignoff builds the statement that attests an authorization. It
// stores nothing: Create checks the signed statement against the uploaded
// document's own digest.
func (s *Authorizations) PrepareSignoff(ctx context.Context, in PrepareAuthorizationSignoffInput) (PreparedSignoff, error) {
	if s == nil {
		return PreparedSignoff{}, errors.New("authorizations store: postgres not configured")
	}
	digest := strings.ToLower(strings.TrimSpace(in.DocumentSHA256))
	switch {
	case !sha256Hex.MatchString(digest):
		return PreparedSignoff{}, errors.New("document_sha256 must be the hex sha256 of the document")
	case strings.TrimSpace(in.ClientName) == "":
		return PreparedSignoff{}, errors.New("client_name is required")
	case in.ValidFrom != nil && in.ValidUntil != nil && !in.ValidFrom.Before(*in.ValidUntil):
		return PreparedSignoff{}, errors.New("valid_from must be before valid_until")
	case strings.TrimSpace(in.Attestation) == "":
		return PreparedSignoff{}, errors.New("a sign-off needs an attestation")
	}
	sc, err := uploadScope(in.Scope, "")
	if err != nil {
		return PreparedSignoff{}, err
	}
	subject := authorizationSubject(digest, in.ClientName, in.ValidFrom, in.ValidUntil, sc.digest)
	p, err := prepareStatement(ctx, s.pool, s.operators, statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: in.Attestation,
		Kind: SignoffKindAuthorization, Subject: subject, At: in.At,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("Client authorization from %s (document sha256 %s), valid %s to %s, attested by %s with key %s",
		subject.ClientName, digest, openEnded(subject.ValidFrom), openEnded(subject.ValidUntil), p.Statement.Operator, p.Statement.KeyID)
	return p, nil
}

func nonEmptyIf(cond bool, s string) string {
	if cond {
		return s
	}
	return ""
}

func openEnded(s string) string {
	if s == "" {
		return "(open)"
	}
	return s
}

// createSigned records an authorization attested by a verified operator
// signature, in one transaction with the stored sign-off. The statement must
// name the uploaded document's own digest and the recorded client and window.
func (s *Authorizations) createSigned(ctx context.Context, in CreateAuthorizationInput, digest, contentType string, pc programRow) (Authorization, bool, error) {
	at := in.At
	if at.IsZero() {
		at = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Authorization{}, false, fmt.Errorf("begin signed authorization: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	sc, err := uploadScope(in.Scope, "")
	if err != nil {
		return Authorization{}, false, err
	}
	want := authorizationSubject(digest, in.ClientName, in.ValidFrom, in.ValidUntil, sc.digest)
	v, err := verifySignoff(ctx, tx, *in.Envelope, SignoffKindAuthorization, 0, want, at)
	if err != nil {
		return Authorization{}, false, err
	}
	row, err := v.input(*in.Envelope)
	if err != nil {
		return Authorization{}, false, err
	}
	sf, err := s.signoffs.Insert(ctx, tx, row)
	if err != nil {
		return Authorization{}, false, err
	}
	rec, err := scanAuthorization(tx.QueryRow(ctx, `
		INSERT INTO harness.authorizations
			(title, client_name, document, document_sha256, content_type, filename,
			 size_bytes, valid_from, valid_until, scope_summary,
			 attested_by, attested_at, attestation, attest_signoff_id,
			 scope, scope_sha256, scope_source, scope_attested_by, scope_recorded_at,
			 program, program_format, program_parser_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22)
		ON CONFLICT (document_sha256) DO NOTHING
		RETURNING `+authorizationColumns,
		in.Title, in.ClientName, in.Document, digest, contentType, in.Filename,
		int64(len(in.Document)), in.ValidFrom, in.ValidUntil, in.ScopeSummary,
		v.operator.Handle, at, strings.TrimSpace(v.statement.Attestation), sf.ID,
		sc.json, sc.digest, sc.source, nonEmptyIf(sc.source != "", v.operator.Handle), sc.at,
		pc.raw, pc.format, pc.version))
	if errors.Is(err, pgx.ErrNoRows) {
		// Already recorded: keep that record and store nothing.
		_ = tx.Rollback(ctx)
		existing, gerr := s.GetByDigest(ctx, digest)
		return existing, false, gerr
	}
	if err != nil {
		return Authorization{}, false, fmt.Errorf("create authorization: %w", err)
	}
	if rec.Audited, err = auditAuthorization(ctx, tx, in.Audit, rec); err != nil {
		return Authorization{}, false, err
	}
	return rec, true, tx.Commit(ctx)
}
