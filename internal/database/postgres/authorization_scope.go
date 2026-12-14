package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/events"
	"tester-harness/internal/subject"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/sandbox"
)

// SignoffKindAuthorizationScope is the statement kind that attests a scope
// recorded after the authorization itself.
const SignoffKindAuthorizationScope = "authorization_scope"

// Where an authorization's scope came from.
const (
	ScopeFromUpload = "upload"
	ScopeFromLate   = "late"
)

// ErrScopeRecorded is a second scope for an authorization that has one.
var ErrScopeRecorded = errors.New("authorization already has a scope")

// ScopeDigest is the sha256 of a target scope's canonical JSON: what an
// attestation of it signs.
func ScopeDigest(t sandbox.TargetScope) (string, []byte, error) { return subject.ScopeDigest(t) }

// recordedScope is a scope as stored on the authorization row.
type recordedScope struct {
	json   []byte
	digest string
	source string
	by     string
	at     *time.Time
}

// uploadScope is the scope recorded with an upload, or none.
func uploadScope(t *sandbox.TargetScope, by string) (recordedScope, error) {
	if t == nil {
		return recordedScope{}, nil
	}
	digest, canon, err := ScopeDigest(*t)
	if err != nil {
		return recordedScope{}, err
	}
	now := time.Now()
	return recordedScope{json: canon, digest: digest, source: ScopeFromUpload, by: by, at: &now}, nil
}

// AuthorizationScopeSubject is what an operator attests when recording a
// scope after the authorization: this authorization, this document, this scope.
type AuthorizationScopeSubject = subject.AuthorizationScope

// PrepareScopeInput asks for the statement that attests a late scope.
type PrepareScopeInput struct {
	AuthorizationID int64
	Operator        string
	KeyID           string
	Attestation     string
	Scope           sandbox.TargetScope
	At              time.Time
}

// PrepareScope builds the statement that records a scope on an authorization
// that has none. It stores nothing.
func (s *Authorizations) PrepareScope(ctx context.Context, in PrepareScopeInput) (PreparedSignoff, error) {
	if s == nil {
		return PreparedSignoff{}, errors.New("authorizations store: postgres not configured")
	}
	a, err := s.Get(ctx, in.AuthorizationID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	if a.Scope != nil {
		return PreparedSignoff{}, fmt.Errorf("authorization %d: %w", a.ID, ErrScopeRecorded)
	}
	digest, _, err := ScopeDigest(in.Scope)
	if err != nil {
		return PreparedSignoff{}, err
	}
	p, err := prepareStatement(ctx, s.pool, s.operators, statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: in.Attestation, Kind: SignoffKindAuthorizationScope,
		Subject: AuthorizationScopeSubject{AuthorizationID: a.ID, DocumentSHA256: a.DocumentSHA256, ScopeSHA256: digest}, At: in.At,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	p.Summary = fmt.Sprintf("Scope of authorization %d from %s (document sha256 %s, scope sha256 %s), attested by %s with key %s",
		a.ID, a.ClientName, a.DocumentSHA256, digest, p.Statement.Operator, p.Statement.KeyID)
	return p, nil
}

// RecordScopeInput records a scope on an authorization that has none: with
// an operator's signed statement, or the typed attester.
type RecordScopeInput struct {
	AuthorizationID  int64
	Scope            sandbox.TargetScope
	Envelope         *attest.Envelope
	AttestedBy       string
	RequireSignature bool
	At               time.Time
	// Audit builds the events that record the scope, written in the
	// transaction that stores it.
	Audit func(Authorization) []events.ActivityEvent
}

// RecordScope gives an authorization recorded without one its scope, once.
func (s *Authorizations) RecordScope(ctx context.Context, in RecordScopeInput) (Authorization, error) {
	if s == nil {
		return Authorization{}, errors.New("authorizations store: postgres not configured")
	}
	if in.Envelope == nil {
		if in.RequireSignature {
			return Authorization{}, fmt.Errorf("%w: the accountability floor requires an operator signature; attest the scope with an enrolled operator key", ErrSignoffRefused)
		}
		if strings.TrimSpace(in.AttestedBy) == "" {
			return Authorization{}, errors.New("attested_by is required: an operator must attest the scope")
		}
	}
	if in.At.IsZero() {
		in.At = time.Now()
	}
	digest, canon, err := ScopeDigest(in.Scope)
	if err != nil {
		return Authorization{}, err
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Authorization{}, fmt.Errorf("begin scope record: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	a, err := scanAuthorization(tx.QueryRow(ctx, `SELECT `+authorizationColumns+` FROM harness.authorizations WHERE id = $1 FOR UPDATE`, in.AuthorizationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return Authorization{}, fmt.Errorf("authorization %d %w", in.AuthorizationID, ErrNotFound)
	}
	if err != nil {
		return Authorization{}, fmt.Errorf("lock authorization %d: %w", in.AuthorizationID, err)
	}
	if a.Scope != nil {
		return Authorization{}, fmt.Errorf("authorization %d: %w", a.ID, ErrScopeRecorded)
	}
	by, signoffID := strings.TrimSpace(in.AttestedBy), (*int64)(nil)
	if in.Envelope != nil {
		want := AuthorizationScopeSubject{AuthorizationID: a.ID, DocumentSHA256: a.DocumentSHA256, ScopeSHA256: digest}
		v, err := verifySignoff(ctx, tx, *in.Envelope, SignoffKindAuthorizationScope, 0, want, in.At)
		if err != nil {
			return Authorization{}, err
		}
		row, err := v.input(*in.Envelope)
		if err != nil {
			return Authorization{}, err
		}
		sf, err := s.signoffs.Insert(ctx, tx, row)
		if err != nil {
			return Authorization{}, err
		}
		by, signoffID = v.operator.Handle, &sf.ID
	}
	out, err := scanAuthorization(tx.QueryRow(ctx, `UPDATE harness.authorizations
		SET scope = $2, scope_sha256 = $3, scope_source = 'late', scope_attested_by = $4, scope_recorded_at = now(), scope_signoff_id = $5
		WHERE id = $1 RETURNING `+authorizationColumns, a.ID, canon, digest, by, signoffID))
	if err != nil {
		return Authorization{}, fmt.Errorf("record scope on authorization %d: %w", a.ID, err)
	}
	if out.Audited, err = auditAuthorization(ctx, tx, in.Audit, out); err != nil {
		return Authorization{}, err
	}
	return out, tx.Commit(ctx)
}
