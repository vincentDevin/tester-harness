package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"tester-harness/internal/events"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/bounty"
	"tester-harness/internal/sandbox"
)

const MaxAuthorizationBytes = 10 << 20

type Authorizations struct {
	pool      *Pool
	operators *Operators
	signoffs  *Signoffs
}

func NewAuthorizations(pool *Pool) *Authorizations {
	if pool == nil {
		return nil
	}
	return &Authorizations{pool: pool, operators: NewOperators(pool), signoffs: NewSignoffs(pool)}
}

type Authorization struct {
	ID             int64      `json:"id"`
	Title          string     `json:"title"`
	ClientName     string     `json:"client_name"`
	DocumentSHA256 string     `json:"document_sha256"`
	ContentType    string     `json:"content_type"`
	Filename       string     `json:"filename,omitempty"`
	SizeBytes      int64      `json:"size_bytes"`
	ValidFrom      *time.Time `json:"valid_from,omitempty"`
	ValidUntil     *time.Time `json:"valid_until,omitempty"`
	ScopeSummary   string     `json:"scope_summary,omitempty"`
	AttestedBy     string     `json:"attested_by,omitempty"`
	AttestedAt     *time.Time `json:"attested_at,omitempty"`
	Attestation    string     `json:"attestation,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
	// SignoffID is the operator signature that attests the document; nil for
	// a legacy typed attestation. KeyID is its signing key.
	SignoffID *int64 `json:"attest_signoff_id,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	// Assurance is AssuranceSigned or AssuranceAttested.
	Assurance string `json:"assurance"`

	// Scope is where the authorization lets testing reach, machine-checked;
	// nil when it was recorded without one. ScopeSource is "upload" (covered
	// by the attestation above) or "late" (its own attestation).
	Scope           *sandbox.TargetScope `json:"scope,omitempty"`
	ScopeSHA256     string               `json:"scope_sha256,omitempty"`
	ScopeSource     string               `json:"scope_source,omitempty"`
	ScopeAttestedBy string               `json:"scope_attested_by,omitempty"`
	ScopeRecordedAt *time.Time           `json:"scope_recorded_at,omitempty"`
	ScopeSignoffID  *int64               `json:"scope_signoff_id,omitempty"`

	// Program is the bug-bounty program the authorization was imported from,
	// read from its document; nil when it was not imported.
	Program *bounty.Imported `json:"program,omitempty"`

	// Audited are the events written with the record, for the bus.
	Audited []events.ActivityEvent `json:"-"`
}

// MachineChecked reports whether the authorization has a structured scope
// that engagement scopes are checked against.
func (a Authorization) MachineChecked() bool { return a.Scope != nil }

func (a Authorization) Attested() bool { return strings.TrimSpace(a.AttestedBy) != "" }

func (a Authorization) CoversAt(t time.Time) (bool, string) {
	if !a.Attested() {
		return false, fmt.Sprintf("authorization %d has not been attested by an operator", a.ID)
	}
	if a.ValidFrom != nil && t.Before(*a.ValidFrom) {
		return false, fmt.Sprintf("authorization %d does not begin until %s",
			a.ID, a.ValidFrom.UTC().Format(time.RFC3339))
	}
	if a.ValidUntil != nil && t.After(*a.ValidUntil) {
		return false, fmt.Sprintf("authorization %d expired on %s",
			a.ID, a.ValidUntil.UTC().Format(time.RFC3339))
	}
	return true, ""
}

const authorizationColumns = `
	id, title, client_name, document_sha256, content_type, filename, size_bytes,
	valid_from, valid_until, scope_summary,
	COALESCE(attested_by, ''), attested_at, COALESCE(attestation, ''), created_at, attest_signoff_id,
	COALESCE((SELECT so.key_id FROM harness.signoffs so WHERE so.id = authorizations.attest_signoff_id), ''),
	scope, scope_sha256, scope_source, scope_attested_by, scope_recorded_at, scope_signoff_id,
	program, program_format, program_parser_version`

const authorizationColumnsQualified = `
	a.id, a.title, a.client_name, a.document_sha256, a.content_type, a.filename, a.size_bytes,
	a.valid_from, a.valid_until, a.scope_summary,
	COALESCE(a.attested_by, ''), a.attested_at, COALESCE(a.attestation, ''), a.created_at, a.attest_signoff_id,
	COALESCE((SELECT so.key_id FROM harness.signoffs so WHERE so.id = a.attest_signoff_id), ''),
	a.scope, a.scope_sha256, a.scope_source, a.scope_attested_by, a.scope_recorded_at, a.scope_signoff_id,
	a.program, a.program_format, a.program_parser_version`

func scanAuthorization(row pgx.Row) (Authorization, error) {
	var a Authorization
	var scope, program []byte
	var programFormat string
	var parserVersion int
	if err := row.Scan(
		&a.ID, &a.Title, &a.ClientName, &a.DocumentSHA256, &a.ContentType, &a.Filename,
		&a.SizeBytes, &a.ValidFrom, &a.ValidUntil, &a.ScopeSummary,
		&a.AttestedBy, &a.AttestedAt, &a.Attestation, &a.CreatedAt, &a.SignoffID, &a.KeyID,
		&scope, &a.ScopeSHA256, &a.ScopeSource, &a.ScopeAttestedBy, &a.ScopeRecordedAt, &a.ScopeSignoffID,
		&program, &programFormat, &parserVersion,
	); err != nil {
		return Authorization{}, err
	}
	if len(scope) > 0 {
		t, err := sandbox.ParseTargetScope(scope)
		if err != nil {
			return Authorization{}, fmt.Errorf("authorization %d: stored scope: %w", a.ID, err)
		}
		a.Scope = &t
	}
	if len(program) > 0 {
		p, err := loadProgram(program, programFormat, parserVersion)
		if err != nil {
			return Authorization{}, fmt.Errorf("authorization %d: stored program: %w", a.ID, err)
		}
		a.Program = p
	}
	a.Assurance = AssuranceAttested
	if a.SignoffID != nil {
		a.Assurance = AssuranceSigned
	}
	return a, nil
}

type CreateAuthorizationInput struct {
	Title        string
	ClientName   string
	Document     []byte
	ContentType  string
	Filename     string
	ValidFrom    *time.Time
	ValidUntil   *time.Time
	ScopeSummary string
	// AttestedBy and Attestation are the legacy typed attestation.
	AttestedBy  string
	Attestation string
	// Envelope is an operator's signed attestation (see PrepareSignoff). When
	// set, the attester and the attestation come from the verified statement.
	Envelope *attest.Envelope
	// RequireSignature refuses the legacy typed attestation.
	RequireSignature bool
	// At is the time a signed attestation is checked against; zero means now.
	At time.Time
	// Scope is the authorization's machine-checked scope, if given at upload;
	// a signed attestation covers its digest.
	Scope *sandbox.TargetScope
	// ProgramFormat names the bounty format the document is a program in, or
	// is empty. The program is read from the document, and Scope must be the
	// scope it maps to.
	ProgramFormat string
	// Audit builds the events that record a new authorization, written in
	// the transaction that stores it.
	Audit func(Authorization) []events.ActivityEvent
}

// Create stores a signed authorization already attested by the operator who
// recorded it. Re-recording the same document returns the existing record with
// created=false; its stored details are kept.
func (s *Authorizations) Create(ctx context.Context, in CreateAuthorizationInput) (rec Authorization, created bool, err error) {
	if s == nil {
		return Authorization{}, false, errors.New("authorizations store: postgres not configured")
	}
	if strings.TrimSpace(in.Title) == "" {
		return Authorization{}, false, errors.New("title is required")
	}
	if strings.TrimSpace(in.ClientName) == "" {
		return Authorization{}, false, errors.New("client_name is required: an authorization with no named client authorizes nothing")
	}
	if in.Envelope == nil {
		if in.RequireSignature {
			return Authorization{}, false, fmt.Errorf("%w: the accountability floor requires an operator signature; attest the document with an enrolled operator key", ErrSignoffRefused)
		}
		if strings.TrimSpace(in.AttestedBy) == "" {
			return Authorization{}, false, errors.New("attested_by is required: an operator must attest that the document is a genuine signed authorization")
		}
	}
	if len(in.Document) == 0 {
		return Authorization{}, false, errors.New("document is required")
	}
	if int64(len(in.Document)) > MaxAuthorizationBytes {
		return Authorization{}, false, fmt.Errorf("document is %d bytes, over the %d-byte limit", len(in.Document), MaxAuthorizationBytes)
	}
	if in.ValidFrom != nil && in.ValidUntil != nil && !in.ValidFrom.Before(*in.ValidUntil) {
		return Authorization{}, false, errors.New("valid_from must be before valid_until")
	}

	var prog *bounty.Imported
	if in.ProgramFormat != "" {
		if prog, err = importProgram(in.ProgramFormat, in.Document, in.Scope); err != nil {
			return Authorization{}, false, err
		}
	}
	pc, err := programColumns(prog)
	if err != nil {
		return Authorization{}, false, err
	}

	sum := sha256.Sum256(in.Document)
	digest := hex.EncodeToString(sum[:])

	contentType := strings.TrimSpace(in.ContentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	if in.Envelope != nil {
		return s.createSigned(ctx, in, digest, contentType, pc)
	}

	sc, err := uploadScope(in.Scope, strings.TrimSpace(in.AttestedBy))
	if err != nil {
		return Authorization{}, false, err
	}
	if sc.source == "" {
		sc.by = ""
	}
	const q = `
		INSERT INTO harness.authorizations
			(title, client_name, document, document_sha256, content_type, filename,
			 size_bytes, valid_from, valid_until, scope_summary,
			 attested_by, attested_at, attestation,
			 scope, scope_sha256, scope_source, scope_attested_by, scope_recorded_at,
			 program, program_format, program_parser_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, now(), NULLIF($12, ''), $13, $14, $15, $16, $17, $18, $19, $20)
		ON CONFLICT (document_sha256) DO NOTHING
		RETURNING ` + authorizationColumns

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Authorization{}, false, fmt.Errorf("begin authorization: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rec, err = scanAuthorization(tx.QueryRow(ctx, q,
		in.Title, in.ClientName, in.Document, digest, contentType, in.Filename,
		int64(len(in.Document)), in.ValidFrom, in.ValidUntil, in.ScopeSummary,
		strings.TrimSpace(in.AttestedBy), in.Attestation,
		sc.json, sc.digest, sc.source, sc.by, sc.at,
		pc.raw, pc.format, pc.version))
	if err != nil {
		_ = tx.Rollback(ctx)
		if errors.Is(err, pgx.ErrNoRows) {
			rec, err = s.GetByDigest(ctx, digest)
			return rec, false, err
		}
		return Authorization{}, false, fmt.Errorf("create authorization: %w", err)
	}
	if rec.Audited, err = auditAuthorization(ctx, tx, in.Audit, rec); err != nil {
		return Authorization{}, false, err
	}
	return rec, true, tx.Commit(ctx)
}

// auditAuthorization writes the events audit builds for rec inside tx.
func auditAuthorization(ctx context.Context, tx pgx.Tx, audit func(Authorization) []events.ActivityEvent, rec Authorization) ([]events.ActivityEvent, error) {
	if audit == nil {
		return nil, nil
	}
	return recordAudit(ctx, tx, audit(rec))
}

func (s *Authorizations) Get(ctx context.Context, id int64) (Authorization, error) {
	if s == nil {
		return Authorization{}, errors.New("authorizations store: postgres not configured")
	}
	return loadAuthorization(ctx, s.pool, id)
}

func (s *Authorizations) GetByDigest(ctx context.Context, digest string) (Authorization, error) {
	if s == nil {
		return Authorization{}, errors.New("authorizations store: postgres not configured")
	}
	rec, err := scanAuthorization(s.pool.QueryRow(ctx,
		`SELECT `+authorizationColumns+` FROM harness.authorizations WHERE document_sha256 = $1`, digest))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Authorization{}, fmt.Errorf("authorization %s %w", digest, ErrNotFound)
		}
		return Authorization{}, fmt.Errorf("get authorization by digest: %w", err)
	}
	return rec, nil
}

func (s *Authorizations) Document(ctx context.Context, id int64) ([]byte, string, string, error) {
	if s == nil {
		return nil, "", "", errors.New("authorizations store: postgres not configured")
	}
	var (
		doc         []byte
		contentType string
		filename    string
		digest      string
	)
	err := s.pool.QueryRow(ctx,
		`SELECT document, content_type, filename, document_sha256 FROM harness.authorizations WHERE id = $1`, id).
		Scan(&doc, &contentType, &filename, &digest)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", "", fmt.Errorf("authorization %d %w", id, ErrNotFound)
		}
		return nil, "", "", fmt.Errorf("read authorization document: %w", err)
	}

	sum := sha256.Sum256(doc)
	if got := hex.EncodeToString(sum[:]); got != digest {
		return nil, "", "", fmt.Errorf(
			"authorization %d failed its integrity check: stored digest %s, actual %s — the document has been altered since it was recorded",
			id, digest, got)
	}
	return doc, contentType, filename, nil
}

func (s *Authorizations) List(ctx context.Context, limit int) ([]Authorization, error) {
	if s == nil {
		return nil, errors.New("authorizations store: postgres not configured")
	}
	q := `SELECT ` + authorizationColumns + ` FROM harness.authorizations ORDER BY created_at DESC, id DESC`
	var args []any
	if limit > 0 {
		args = append(args, limit)
		q += " LIMIT $1"
	}

	return collect(ctx, s.pool, "list authorizations", scanAuthorization, q, args...)
}

func (s *Authorizations) ForEngagement(ctx context.Context, engagementID int64) (Authorization, error) {
	if s == nil {
		return Authorization{}, errors.New("authorizations store: postgres not configured")
	}
	const q = `
		SELECT ` + authorizationColumnsQualified + `
		FROM harness.authorizations a
		JOIN harness.engagements e ON e.authorization_id = a.id
		WHERE e.id = $1`
	rec, err := scanAuthorization(s.pool.QueryRow(ctx, q, engagementID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Authorization{}, fmt.Errorf("engagement %d has no authorization %w", engagementID, ErrNotFound)
		}
		return Authorization{}, fmt.Errorf("authorization for engagement %d: %w", engagementID, err)
	}
	return rec, nil
}
