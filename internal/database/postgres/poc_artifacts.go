package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/subject"
)

// SignoffKindPoCApproval is the statement kind of an operator's signed review
// of a proof-of-concept artifact: this exact body, byte for byte. It is
// required for a PoC to run regardless of the operator-signature floor setting.
const SignoffKindPoCApproval = "poc_approval"

// PoCApprovalSubject is what an operator signs to approve a PoC.
type PoCApprovalSubject = subject.PoCApproval

// PoC statuses. A draft or a submitted PoC is inert; only an approved one
// runs, and any edit after approval supersedes the row and voids it.
const (
	PoCStatusDraft      = "draft"
	PoCStatusSubmitted  = "submitted"
	PoCStatusApproved   = "approved"
	PoCStatusRejected   = "rejected"
	PoCStatusSuperseded = "superseded"
)

// PoC languages the sandbox may compile or run. The harness process never
// compiles or runs a PoC body: execution is dispatched into the sandbox.
const (
	PoCLanguagePython = "python"
	PoCLanguageShell  = "sh"
	PoCLanguageC      = "c"
	PoCLanguageGo     = "go"
)

// maxPoCBodyBytes caps a PoC body: it is a reviewable artifact, not a payload
// dump. A body over the cap is refused before it is stored.
const maxPoCBodyBytes = 64 << 10

// PoCArtifacts stores reviewed, versioned proof-of-concept artifacts.
type PoCArtifacts struct {
	pool *Pool
}

// NewPoCArtifacts returns the store over pool, or nil without one.
func NewPoCArtifacts(pool *Pool) *PoCArtifacts {
	if pool == nil {
		return nil
	}
	return &PoCArtifacts{pool: pool}
}

var errPoCUnconfigured = errors.New("poc artifacts store: postgres not configured")

// ErrPoCNotSubmitted is returned when an action needs a submitted PoC but the
// artifact is in another state (draft, approved, rejected or superseded).
var ErrPoCNotSubmitted = errors.New("PoC is not submitted")

// PoCArtifact is one versioned PoC body and its provenance and review.
type PoCArtifact struct {
	ID            int64      `json:"id"`
	EngagementID  int64      `json:"engagement_id"`
	CVEID         string     `json:"cve_id,omitempty"`
	SourceRefs    []any      `json:"source_refs"`
	Language      string     `json:"language"`
	Body          string     `json:"body"`
	BodySHA256    string     `json:"body_sha256"`
	PredicateKind string     `json:"predicate_kind,omitempty"`
	PredicateMark string     `json:"predicate_marker,omitempty"`
	Status        string     `json:"status"`
	DraftedBy     string     `json:"drafted_by"`
	ReviewedBy    string     `json:"reviewed_by,omitempty"`
	ReviewedAt    *time.Time `json:"reviewed_at,omitempty"`
	SignoffID     *int64     `json:"signoff_id,omitempty"`
	CreatedAt     time.Time  `json:"created_at"`
}

// PoCBodyDigest is the hex SHA-256 of a PoC body, byte for byte.
func PoCBodyDigest(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:])
}

const pocColumns = `
	id, engagement_id, cve_id, source_refs, language, body, body_sha256,
	predicate_kind, predicate_marker, status, drafted_by, reviewed_by, reviewed_at,
	signoff_id, created_at`

func scanPoC(row pgx.Row) (PoCArtifact, error) {
	var (
		p          PoCArtifact
		sourceRefs []byte
	)
	if err := row.Scan(
		&p.ID, &p.EngagementID, &p.CVEID, &sourceRefs, &p.Language, &p.Body, &p.BodySHA256,
		&p.PredicateKind, &p.PredicateMark, &p.Status, &p.DraftedBy, &p.ReviewedBy, &p.ReviewedAt,
		&p.SignoffID, &p.CreatedAt,
	); err != nil {
		return PoCArtifact{}, err
	}
	p.SourceRefs = []any{}
	if len(sourceRefs) > 0 {
		if err := json.Unmarshal(sourceRefs, &p.SourceRefs); err != nil {
			return PoCArtifact{}, fmt.Errorf("decode PoC source_refs: %w", err)
		}
	}
	return p, nil
}

// DraftPoCInput creates or revises a PoC draft. Revising an approved or
// submitted artifact supersedes it and starts a new draft, so the new body has
// a new hash and needs a fresh review; revising a draft edits it in place.
type DraftPoCInput struct {
	EngagementID  int64
	CVEID         string
	SourceRefs    []any
	Language      string
	Body          string
	PredicateKind string
	PredicateMark string
	DraftedBy     string
	ReviseID      int64
}

// Draft writes a new draft row, or revises an existing one. It records nothing
// beyond the row; the caller publishes the event.
func (s *PoCArtifacts) Draft(ctx context.Context, in DraftPoCInput) (PoCArtifact, error) {
	if s == nil {
		return PoCArtifact{}, errPoCUnconfigured
	}
	if in.EngagementID == 0 {
		return PoCArtifact{}, errors.New("engagement_id is required: a PoC nothing can attribute is not a record")
	}
	lang := strings.ToLower(strings.TrimSpace(in.Language))
	if !validPoCLanguage(lang) {
		return PoCArtifact{}, fmt.Errorf("language %q is not one the sandbox may run (python, sh, c, go)", in.Language)
	}
	if strings.TrimSpace(in.Body) == "" {
		return PoCArtifact{}, errors.New("body is required: an empty PoC is not reviewable")
	}
	if len(in.Body) > maxPoCBodyBytes {
		return PoCArtifact{}, fmt.Errorf("body is %d bytes, over the %d-byte cap", len(in.Body), maxPoCBodyBytes)
	}
	draftedBy := strings.TrimSpace(in.DraftedBy)
	if draftedBy == "" {
		return PoCArtifact{}, errors.New("drafted_by is required")
	}

	refs := in.SourceRefs
	if refs == nil {
		refs = []any{}
	}
	refsJSON, err := json.Marshal(refs)
	if err != nil {
		refsJSON = []byte(`[]`)
	}

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("draft PoC: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if in.ReviseID != 0 {
		existing, err := scanPoC(tx.QueryRow(ctx, `SELECT `+pocColumns+` FROM harness.poc_artifacts WHERE id = $1 FOR UPDATE`, in.ReviseID))
		if errors.Is(err, pgx.ErrNoRows) {
			return PoCArtifact{}, fmt.Errorf("PoC %d %w", in.ReviseID, ErrNotFound)
		}
		if err != nil {
			return PoCArtifact{}, fmt.Errorf("load PoC %d to revise: %w", in.ReviseID, err)
		}
		if existing.EngagementID != in.EngagementID {
			return PoCArtifact{}, fmt.Errorf("PoC %d belongs to engagement %d, not %d", in.ReviseID, existing.EngagementID, in.EngagementID)
		}
		if existing.Status == PoCStatusDraft {
			rec, err := scanPoC(tx.QueryRow(ctx, `
				UPDATE harness.poc_artifacts
				SET cve_id = $2, source_refs = $3, language = $4, body = $5, body_sha256 = $6,
				    predicate_kind = $7, predicate_marker = $8, drafted_by = $9
				WHERE id = $1 RETURNING `+pocColumns,
				existing.ID, strings.TrimSpace(in.CVEID), refsJSON, lang, in.Body, PoCBodyDigest(in.Body),
				strings.TrimSpace(in.PredicateKind), in.PredicateMark, draftedBy))
			if err != nil {
				return PoCArtifact{}, fmt.Errorf("revise PoC draft %d: %w", existing.ID, err)
			}
			if err := tx.Commit(ctx); err != nil {
				return PoCArtifact{}, fmt.Errorf("revise PoC draft: commit: %w", err)
			}
			return rec, nil
		}
		// Revising an approved/submitted/rejected artifact supersedes it: the
		// old row is no longer runnable and its review is left with its body.
		if _, err := tx.Exec(ctx, `UPDATE harness.poc_artifacts SET status = $2 WHERE id = $1`, existing.ID, PoCStatusSuperseded); err != nil {
			return PoCArtifact{}, fmt.Errorf("supersede PoC %d: %w", existing.ID, err)
		}
	}

	rec, err := scanPoC(tx.QueryRow(ctx, `
		INSERT INTO harness.poc_artifacts
			(engagement_id, cve_id, source_refs, language, body, body_sha256,
			 predicate_kind, predicate_marker, status, drafted_by)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
		RETURNING `+pocColumns,
		in.EngagementID, strings.TrimSpace(in.CVEID), refsJSON, lang, in.Body, PoCBodyDigest(in.Body),
		strings.TrimSpace(in.PredicateKind), in.PredicateMark, PoCStatusDraft, draftedBy))
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("insert PoC draft: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return PoCArtifact{}, fmt.Errorf("insert PoC draft: commit: %w", err)
	}
	return rec, nil
}

func validPoCLanguage(lang string) bool {
	switch lang {
	case PoCLanguagePython, PoCLanguageShell, PoCLanguageC, PoCLanguageGo:
		return true
	}
	return false
}

// Submit moves a draft to submitted, where the operator's review queue picks
// it up. A draft is the only status that may be submitted.
func (s *PoCArtifacts) Submit(ctx context.Context, id, engagementID int64) (PoCArtifact, error) {
	if s == nil {
		return PoCArtifact{}, errPoCUnconfigured
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("submit PoC: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	p, err := scanPoC(tx.QueryRow(ctx, `SELECT `+pocColumns+` FROM harness.poc_artifacts WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w", id, ErrNotFound)
	}
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("load PoC %d to submit: %w", id, err)
	}
	if p.EngagementID != engagementID {
		return PoCArtifact{}, fmt.Errorf("PoC %d belongs to engagement %d, not %d", id, p.EngagementID, engagementID)
	}
	if p.Status != PoCStatusDraft {
		return PoCArtifact{}, fmt.Errorf("PoC %d is %s, not a draft; only a draft may be submitted", id, p.Status)
	}
	rec, err := scanPoC(tx.QueryRow(ctx, `
		UPDATE harness.poc_artifacts SET status = $2 WHERE id = $1 RETURNING `+pocColumns,
		id, PoCStatusSubmitted))
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("submit PoC %d: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return PoCArtifact{}, fmt.Errorf("submit PoC: commit: %w", err)
	}
	return rec, nil
}

// PrepareApproveInput asks for the statement an operator signs to approve a
// submitted PoC.
type PrepareApproveInput struct {
	PoCID       int64
	Operator    string
	KeyID       string
	Attestation string
	At          time.Time
}

// PrepareApprove builds the statement that approves a submitted PoC. It stores
// nothing; ApproveSigned checks the signed statement against the body as it
// then stands.
func (s *PoCArtifacts) PrepareApprove(ctx context.Context, in PrepareApproveInput) (PreparedSignoff, error) {
	if s == nil {
		return PreparedSignoff{}, errPoCUnconfigured
	}
	p, err := s.Get(ctx, in.PoCID)
	if err != nil {
		return PreparedSignoff{}, err
	}
	if p.Status != PoCStatusSubmitted {
		return PreparedSignoff{}, fmt.Errorf("PoC %d %w (%s)", p.ID, ErrPoCNotSubmitted, p.Status)
	}
	attestation := strings.TrimSpace(in.Attestation)
	if attestation == "" {
		attestation = fmt.Sprintf("approve PoC #%d (body sha256 %s)", p.ID, p.BodySHA256)
	}
	prep, err := prepareStatement(ctx, s.pool, NewOperators(s.pool), statementRequest{
		Operator: in.Operator, KeyID: in.KeyID, Attestation: attestation, Kind: SignoffKindPoCApproval,
		EngagementID: p.EngagementID, Subject: subject.NewPoCApproval(p.ID, p.BodySHA256), At: in.At,
	})
	if err != nil {
		return PreparedSignoff{}, err
	}
	prep.Summary = fmt.Sprintf("Approve PoC #%d (body sha256 %s) on engagement %d, signed by %s with key %s",
		p.ID, p.BodySHA256, p.EngagementID, prep.Statement.Operator, prep.Statement.KeyID)
	return prep, nil
}

// ApproveSignedInput is an operator's signed approval of a submitted PoC.
type ApproveSignedInput struct {
	PoCID    int64
	Envelope attest.Envelope
	At       time.Time
	// Evidence, when set, is the approved body as an evidence blob, recorded
	// in the approval transaction so the artifact travels in the export.
	Evidence *EvidenceBlob
}

// ApproveSigned approves a submitted PoC with an operator's signed statement,
// in one transaction with the stored sign-off. The reviewer is the verified
// operator. The sign-off is over the body's exact hash, so it vouches for this
// code and nothing else.
func (s *PoCArtifacts) ApproveSigned(ctx context.Context, in ApproveSignedInput) (PoCArtifact, error) {
	if s == nil {
		return PoCArtifact{}, errPoCUnconfigured
	}
	if in.At.IsZero() {
		in.At = time.Now()
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("approve PoC: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	p, err := scanPoC(tx.QueryRow(ctx, `SELECT `+pocColumns+` FROM harness.poc_artifacts WHERE id = $1 FOR UPDATE`, in.PoCID))
	if errors.Is(err, pgx.ErrNoRows) {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w", in.PoCID, ErrNotFound)
	}
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("load PoC %d to approve: %w", in.PoCID, err)
	}
	if p.Status != PoCStatusSubmitted {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w (%s)", p.ID, ErrPoCNotSubmitted, p.Status)
	}

	want := subject.NewPoCApproval(p.ID, p.BodySHA256)
	v, err := verifySignoff(ctx, tx, in.Envelope, SignoffKindPoCApproval, p.EngagementID, want, in.At)
	if err != nil {
		return PoCArtifact{}, err
	}
	row, err := v.input(in.Envelope)
	if err != nil {
		return PoCArtifact{}, err
	}
	sf, err := NewSignoffs(s.pool).Insert(ctx, tx, row)
	if err != nil {
		return PoCArtifact{}, err
	}
	rec, err := scanPoC(tx.QueryRow(ctx, `
		UPDATE harness.poc_artifacts
		SET status = $2, reviewed_by = $3, reviewed_at = now(), signoff_id = $4
		WHERE id = $1 RETURNING `+pocColumns,
		p.ID, PoCStatusApproved, v.operator.Handle, sf.ID))
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("approve PoC %d: %w", p.ID, err)
	}
	if in.Evidence != nil {
		if err := recordEvidence(ctx, tx, *in.Evidence, EvidenceRef{
			EngagementID: p.EngagementID, Kind: EvidenceKindPoC,
			RefTable: EvidenceRefPoCArtifacts, RefID: strconv.FormatInt(p.ID, 10),
		}); err != nil {
			return PoCArtifact{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return PoCArtifact{}, fmt.Errorf("approve PoC: commit: %w", err)
	}
	return rec, nil
}

// RejectPoCInput is an operator's rejection of a submitted PoC. A rejection is
// a typed, admin-token action — it makes the PoC runnable in no state, so it
// needs no signature; only approval carries one.
type RejectPoCInput struct {
	PoCID      int64
	ReviewedBy string
}

// Reject moves a submitted PoC to rejected.
func (s *PoCArtifacts) Reject(ctx context.Context, in RejectPoCInput) (PoCArtifact, error) {
	if s == nil {
		return PoCArtifact{}, errPoCUnconfigured
	}
	by := strings.TrimSpace(in.ReviewedBy)
	if by == "" {
		return PoCArtifact{}, errors.New("reviewed_by is required")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("reject PoC: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	p, err := scanPoC(tx.QueryRow(ctx, `SELECT `+pocColumns+` FROM harness.poc_artifacts WHERE id = $1 FOR UPDATE`, in.PoCID))
	if errors.Is(err, pgx.ErrNoRows) {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w", in.PoCID, ErrNotFound)
	}
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("load PoC %d to reject: %w", in.PoCID, err)
	}
	if p.Status != PoCStatusSubmitted {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w (%s)", p.ID, ErrPoCNotSubmitted, p.Status)
	}
	rec, err := scanPoC(tx.QueryRow(ctx, `
		UPDATE harness.poc_artifacts SET status = $2, reviewed_by = $3, reviewed_at = now()
		WHERE id = $1 RETURNING `+pocColumns, p.ID, PoCStatusRejected, by))
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("reject PoC %d: %w", p.ID, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return PoCArtifact{}, fmt.Errorf("reject PoC: commit: %w", err)
	}
	return rec, nil
}

// Get returns a PoC by id.
func (s *PoCArtifacts) Get(ctx context.Context, id int64) (PoCArtifact, error) {
	if s == nil {
		return PoCArtifact{}, errPoCUnconfigured
	}
	p, err := scanPoC(s.pool.QueryRow(ctx, `SELECT `+pocColumns+` FROM harness.poc_artifacts WHERE id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w", id, ErrNotFound)
	}
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("get PoC %d: %w", id, err)
	}
	return p, nil
}

// List returns a PoC list, newest first. Status "" lists all of an
// engagement's PoCs; otherwise it filters, with engagementID 0 meaning every
// engagement (the operator's cross-engagement review queue).
func (s *PoCArtifacts) List(ctx context.Context, engagementID int64, status string, limit int) ([]PoCArtifact, error) {
	if s == nil {
		return nil, errPoCUnconfigured
	}
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	q := `SELECT ` + pocColumns + ` FROM harness.poc_artifacts`
	var where []string
	var args []any
	if engagementID > 0 {
		args = append(args, engagementID)
		where = append(where, fmt.Sprintf("engagement_id = $%d", len(args)))
	}
	if status = strings.TrimSpace(status); status != "" {
		args = append(args, status)
		where = append(where, fmt.Sprintf("status = $%d", len(args)))
	}
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	args = append(args, limit)
	q += fmt.Sprintf(" ORDER BY created_at DESC, id DESC LIMIT $%d", len(args))
	return collect(ctx, s.pool, "list PoCs", scanPoC, q, args...)
}

// ResolveApproved returns the approved, non-superseded PoC for an id on the
// given engagement. An absent, unapproved or superseded id — or one belonging
// to another engagement — is refused exactly as an unknown catalogue module is.
// The row is read under FOR UPDATE so the body, digest and sign-off it returns
// cannot be swapped between this check and the caller's use of it.
func (s *PoCArtifacts) ResolveApproved(ctx context.Context, engagementID, id int64) (PoCArtifact, error) {
	if s == nil {
		return PoCArtifact{}, errPoCUnconfigured
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("resolve PoC: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	p, err := scanPoC(tx.QueryRow(ctx, `SELECT `+pocColumns+` FROM harness.poc_artifacts WHERE id = $1 FOR UPDATE`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w", id, ErrNotFound)
	}
	if err != nil {
		return PoCArtifact{}, fmt.Errorf("get PoC %d: %w", id, err)
	}
	if p.Status != PoCStatusApproved {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w: it is %s, not approved", id, ErrNotFound, p.Status)
	}
	if p.EngagementID != engagementID {
		return PoCArtifact{}, fmt.Errorf("PoC %d %w: it belongs to engagement %d, not %d", id, ErrNotFound, p.EngagementID, engagementID)
	}
	if err := tx.Commit(ctx); err != nil {
		return PoCArtifact{}, fmt.Errorf("resolve PoC: commit: %w", err)
	}
	return p, nil
}

// VerifyPoCApproval is the execution-time verification that a stored
// poc_approval sign-off actually covers this PoC id and this exact body. Verify
// alone recomputes the signed subject from the current row — it proves the
// signature is intact, not that it named this artifact — so the explicit
// subject comparison here is what closes a signoff_id repointed at an
// unrelated sign-off or at a valid sign-off of a different kind.
func (s *Signoffs) VerifyPoCApproval(ctx context.Context, signoffID, pocID int64, body string) error {
	v, err := s.Verify(ctx, signoffID)
	if err != nil {
		return err
	}
	if v.Kind != SignoffKindPoCApproval {
		return fmt.Errorf("sign-off %d is a %q sign-off, not a %q operator PoC approval", signoffID, v.Kind, SignoffKindPoCApproval)
	}
	if !v.Valid {
		return fmt.Errorf("sign-off %d did not verify: failed checks %s", signoffID, strings.Join(v.Failed(), ", "))
	}
	// pocApprovalSubjectFor recomputes the signed subject from the stored body
	// and refuses a body that no longer matches its recorded hash.
	got, err := s.pocApprovalSubjectFor(ctx, signoffID)
	if err != nil {
		return err
	}
	want := subject.NewPoCApproval(pocID, PoCBodyDigest(body))
	if got != want {
		return fmt.Errorf("sign-off %d covers PoC %d with body digest %s, not PoC %d with body digest %s",
			signoffID, got.PoCID, got.BodySHA256, pocID, want.BodySHA256)
	}
	return nil
}

// pocApprovalSubjectFor recomputes a poc_approval sign-off's subject from the
// artifact it approved: the artifact id and the digest of its stored body. It
// also refuses a row whose stored body no longer hashes to its recorded
// body_sha256, so an edited body or a forged digest breaks verification.
func (s *Signoffs) pocApprovalSubjectFor(ctx context.Context, signoffID int64) (PoCApprovalSubject, error) {
	var (
		pocID  int64
		body   string
		stored string
	)
	err := s.pool.QueryRow(ctx, `SELECT id, body, body_sha256 FROM harness.poc_artifacts WHERE signoff_id = $1`, signoffID).
		Scan(&pocID, &body, &stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return PoCApprovalSubject{}, errors.New("no PoC references this sign-off")
	}
	if err != nil {
		return PoCApprovalSubject{}, fmt.Errorf("load the approved PoC: %w", err)
	}
	digest := PoCBodyDigest(body)
	if stored != digest {
		return PoCApprovalSubject{}, fmt.Errorf("PoC %d's stored body no longer hashes to its recorded body_sha256", pocID)
	}
	return subject.NewPoCApproval(pocID, digest), nil
}
