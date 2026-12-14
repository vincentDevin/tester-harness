package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/attest"
	"tester-harness/internal/capability"
)

// SignoffKindCapability is the statement kind of an operator's reload of a
// capability revision.
const SignoffKindCapability = "capability_revision"

// CapabilityAdoptionSubject is what an operator signs to reload a revision:
// the exact revision, its content hash, what it supersedes and whether it
// changes behaviour. The store re-derives it at adopt time so a stale
// signature is refused.
type CapabilityAdoptionSubject struct {
	RevisionID         int64  `json:"revision_id"`
	Kind               string `json:"kind"`
	Name               string `json:"name"`
	ContentSHA256      string `json:"content_sha256"`
	PreviousRevisionID int64  `json:"previous_revision_id,omitempty"`
	BehaviorChanging   bool   `json:"behavior_changing"`
}

// CapabilityRevisions stages and gates capability-layer revisions. A revision
// swaps into the running layer only after an operator's signed adoption; the
// previous revision stays for rollback.
type CapabilityRevisions struct {
	pool *Pool
}

// NewCapabilityRevisions returns the store over pool, or nil without one.
func NewCapabilityRevisions(pool *Pool) *CapabilityRevisions {
	if pool == nil {
		return nil
	}
	return &CapabilityRevisions{pool: pool}
}

const capabilityRevisionColumns = `id, fingerprint, kind, name, manifest, content_sha256,
	provenance, gate_results, diff, behavior_changing, status, previous_revision_id,
	proposed_by, proposed_at, decided_at, COALESCE(decided_by, ''), signoff_id, note`

func scanCapabilityRevision(row pgx.Row) (capability.Revision, error) {
	var (
		r          capability.Revision
		manifest   []byte
		provenance []byte
		gates      []byte
	)
	err := row.Scan(
		&r.ID, &r.Fingerprint, &r.Kind, &r.Name, &manifest, &r.ContentHash,
		&provenance, &gates, &r.Diff, &r.BehaviorChanging, &r.Status, &r.PreviousRevisionID,
		&r.ProposedBy, &r.ProposedAt, &r.DecidedAt, &r.DecidedBy, &r.SignoffID, &r.Note,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return capability.Revision{}, ErrNotFound
	}
	if err != nil {
		return capability.Revision{}, fmt.Errorf("read capability revision: %w", err)
	}
	if err := json.Unmarshal(manifest, &r.Manifest); err != nil {
		return capability.Revision{}, fmt.Errorf("capability revision %d manifest: %w", r.ID, err)
	}
	if err := json.Unmarshal(provenance, &r.Provenance); err != nil {
		return capability.Revision{}, fmt.Errorf("capability revision %d provenance: %w", r.ID, err)
	}
	if len(gates) > 0 {
		_ = json.Unmarshal(gates, &r.GateResults)
	}
	return r, nil
}

// Stage validates provenance and stores a new staged revision with its diff
// against the currently active revision for that capability. Staging the same
// manifest again returns the existing row.
func (s *CapabilityRevisions) Stage(ctx context.Context, m capability.Manifest, by string) (capability.Revision, error) {
	if s == nil {
		return capability.Revision{}, errors.New("capability revisions store: postgres not configured")
	}
	if err := m.Validate(); err != nil {
		return capability.Revision{}, err
	}
	if m.Provenance.LessonID <= 0 && m.Provenance.EngagementID <= 0 {
		return capability.Revision{}, fmt.Errorf("capability: a revision needs provenance: a confirmed lesson_id or a closed engagement_id")
	}
	if err := s.provenanceOK(ctx, s.pool, m.Provenance); err != nil {
		return capability.Revision{}, err
	}
	hash, err := m.ContentHash()
	if err != nil {
		return capability.Revision{}, err
	}
	fp, err := m.Fingerprint()
	if err != nil {
		return capability.Revision{}, err
	}
	manifestRaw, err := json.Marshal(m)
	if err != nil {
		return capability.Revision{}, err
	}
	provRaw, err := json.Marshal(m.Provenance)
	if err != nil {
		return capability.Revision{}, err
	}
	gates, err := json.Marshal(map[string]any{
		"schema_valid": true, "kind_reloadable": true, "immutable_surfaces": "refused",
		"provenance_verified": true, "behavior_changing": m.BehaviorChanging(),
	})
	if err != nil {
		return capability.Revision{}, err
	}
	var prev capability.Manifest
	prevRaw, prevErr := s.activeManifest(ctx, s.pool, m.Kind, m.Name)
	var prevPtr *capability.Manifest
	if prevErr == nil {
		if err := json.Unmarshal(prevRaw, &prev); err != nil {
			return capability.Revision{}, fmt.Errorf("active %s %s manifest: %w", m.Kind, m.Name, err)
		}
		prevPtr = &prev
	} else if !errors.Is(prevErr, ErrNotFound) {
		return capability.Revision{}, prevErr
	}
	diff := capability.Diff(prevPtr, m)
	by = strings.TrimSpace(by)
	if by == "" {
		by = "tester-harness"
	}

	var id int64
	err = s.pool.QueryRow(ctx, `
		INSERT INTO harness.capability_revisions
			(fingerprint, kind, name, manifest, content_sha256, provenance, gate_results, diff, behavior_changing, status, proposed_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (fingerprint) DO NOTHING
		RETURNING id`,
		fp, m.Kind, m.Name, manifestRaw, hash, provRaw, gates, diff, m.BehaviorChanging(), capability.StatusStaged, by).
		Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		rev, gerr := scanCapabilityRevision(s.pool.QueryRow(ctx,
			`SELECT `+capabilityRevisionColumns+` FROM harness.capability_revisions WHERE fingerprint = $1`, fp))
		if gerr != nil {
			return capability.Revision{}, gerr
		}
		return rev, nil
	}
	if err != nil {
		return capability.Revision{}, fmt.Errorf("stage capability revision: %w", err)
	}
	return s.Get(ctx, id)
}

// provenanceOK checks that a revision's recorded source exists and is
// evidence-bearing: a lesson derived from outcomes (not rejected/rolled back),
// or a closed engagement with a recorded outcome.
func (s *CapabilityRevisions) provenanceOK(ctx context.Context, q rowQuerier, p capability.Provenance) error {
	if p.LessonID > 0 {
		var status string
		err := q.QueryRow(ctx, `SELECT status FROM harness.lessons WHERE id = $1`, p.LessonID).Scan(&status)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("capability: provenance lesson %d does not exist", p.LessonID)
		}
		if err != nil {
			return fmt.Errorf("read provenance lesson %d: %w", p.LessonID, err)
		}
		if status == "rejected" || status == "rolled_back" {
			return fmt.Errorf("capability: provenance lesson %d is %s, not confirmed by recorded outcomes", p.LessonID, status)
		}
	}
	if p.EngagementID > 0 {
		var one int
		err := q.QueryRow(ctx, `SELECT 1 FROM harness.engagement_outcomes WHERE engagement_id = $1`, p.EngagementID).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("capability: provenance engagement %d has no recorded outcome", p.EngagementID)
		}
		if err != nil {
			return fmt.Errorf("read provenance engagement %d: %w", p.EngagementID, err)
		}
	}
	return nil
}

func (s *CapabilityRevisions) activeManifest(ctx context.Context, q rowQuerier, kind, name string) (json.RawMessage, error) {
	var raw []byte
	err := q.QueryRow(ctx, `SELECT manifest FROM harness.capability_revisions
		WHERE kind = $1 AND name = $2 AND status = 'active'`, kind, name).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read active capability %s %s: %w", kind, name, err)
	}
	return raw, nil
}

// Get returns one revision.
func (s *CapabilityRevisions) Get(ctx context.Context, id int64) (capability.Revision, error) {
	if s == nil {
		return capability.Revision{}, errors.New("capability revisions store: postgres not configured")
	}
	return s.get(ctx, s.pool, id, "")
}

func (s *CapabilityRevisions) get(ctx context.Context, q rowQuerier, id int64, suffix string) (capability.Revision, error) {
	rev, err := scanCapabilityRevision(q.QueryRow(ctx,
		`SELECT `+capabilityRevisionColumns+` FROM harness.capability_revisions WHERE id = $1`+suffix, id))
	if errors.Is(err, ErrNotFound) {
		return capability.Revision{}, fmt.Errorf("capability revision %d %w", id, ErrNotFound)
	}
	return rev, err
}

// List returns revisions matching f, newest first.
func (s *CapabilityRevisions) List(ctx context.Context, f capability.ListFilter) ([]capability.Revision, error) {
	if s == nil {
		return nil, errors.New("capability revisions store: postgres not configured")
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx, `SELECT `+capabilityRevisionColumns+` FROM harness.capability_revisions
		WHERE ($1 = '' OR status = $1) AND ($2 = '' OR kind = $2) AND ($3 = '' OR name = $3)
		ORDER BY proposed_at DESC, id DESC LIMIT $4`, f.Status, f.Kind, f.Name, limit)
	if err != nil {
		return nil, fmt.Errorf("list capability revisions: %w", err)
	}
	defer rows.Close()
	var out []capability.Revision
	for rows.Next() {
		rev, err := scanCapabilityRevision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list capability revisions: %w", err)
	}
	return out, nil
}

// Active returns the revisions currently in force, sorted by kind and name.
func (s *CapabilityRevisions) Active(ctx context.Context) ([]capability.Revision, error) {
	if s == nil {
		return nil, errors.New("capability revisions store: postgres not configured")
	}
	rows, err := s.pool.Query(ctx, `SELECT `+capabilityRevisionColumns+` FROM harness.capability_revisions
		WHERE status = 'active' ORDER BY kind, name`)
	if err != nil {
		return nil, fmt.Errorf("list active capability revisions: %w", err)
	}
	defer rows.Close()
	var out []capability.Revision
	for rows.Next() {
		rev, err := scanCapabilityRevision(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, rev)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list active capability revisions: %w", err)
	}
	return out, nil
}

// PrepareAdoption builds the statement an operator signs to reload revision.
func (s *CapabilityRevisions) PrepareAdoption(ctx context.Context, id int64, operator, keyID, attestation string, at time.Time) (capability.Prepared, error) {
	if s == nil {
		return capability.Prepared{}, errors.New("capability revisions store: postgres not configured")
	}
	rev, err := s.Get(ctx, id)
	if err != nil {
		return capability.Prepared{}, err
	}
	if rev.Status != capability.StatusStaged {
		return capability.Prepared{}, fmt.Errorf("capability revision %d %w: it is %s, not staged", id, ErrNotFound, rev.Status)
	}
	subject, err := s.adoptionSubject(ctx, s.pool, rev)
	if err != nil {
		return capability.Prepared{}, err
	}
	p, err := prepareStatement(ctx, s.pool, NewOperators(s.pool), statementRequest{
		Operator: operator, KeyID: keyID, Attestation: attestation,
		Kind: SignoffKindCapability, Subject: subject, At: at,
	})
	if err != nil {
		return capability.Prepared{}, err
	}
	summary := fmt.Sprintf("Reload capability %s %q as revision #%d (content sha256 %s, behavior_changing=%v, supersedes %d), signed by %s with key %s",
		rev.Kind, rev.Name, rev.ID, subject.ContentSHA256, subject.BehaviorChanging, subject.PreviousRevisionID,
		p.Statement.Operator, p.Statement.KeyID)
	return capability.Prepared{Canonical: p.Canonical, SHA256: p.SHA256, Summary: summary, Statement: p.Statement}, nil
}

// adoptionSubject re-derives what is being reloaded from the revision and the
// currently active revision for its capability.
func (s *CapabilityRevisions) adoptionSubject(ctx context.Context, q rowQuerier, rev capability.Revision) (CapabilityAdoptionSubject, error) {
	var prevID int64
	err := q.QueryRow(ctx, `SELECT id FROM harness.capability_revisions
		WHERE kind = $1 AND name = $2 AND status = 'active' FOR UPDATE`, rev.Kind, rev.Name).Scan(&prevID)
	if errors.Is(err, pgx.ErrNoRows) {
		prevID = 0
	} else if err != nil {
		return CapabilityAdoptionSubject{}, fmt.Errorf("read active capability: %w", err)
	}
	return CapabilityAdoptionSubject{
		RevisionID: rev.ID, Kind: rev.Kind, Name: rev.Name, ContentSHA256: rev.ContentHash,
		PreviousRevisionID: prevID, BehaviorChanging: rev.BehaviorChanging,
	}, nil
}

// Activate applies a signed adoption: it verifies the operator's signature over
// exactly the revision and active state now in force, refuses a proposer
// reloading their own revision, stores the sign-off, supersedes the previous
// active revision and marks this one active — all in one transaction.
func (s *CapabilityRevisions) Activate(ctx context.Context, id int64, envelope attest.Envelope) (capability.Revision, error) {
	if s == nil {
		return capability.Revision{}, errors.New("capability revisions store: postgres not configured")
	}
	at := time.Now()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return capability.Revision{}, fmt.Errorf("begin capability reload: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rev, err := s.get(ctx, tx, id, " FOR UPDATE")
	if err != nil {
		return capability.Revision{}, err
	}
	if rev.Status != capability.StatusStaged {
		return capability.Revision{}, fmt.Errorf("capability revision %d %w: it is %s, not staged", id, ErrNotFound, rev.Status)
	}
	want, err := s.adoptionSubject(ctx, tx, rev)
	if err != nil {
		return capability.Revision{}, err
	}
	v, err := verifySignoff(ctx, tx, envelope, SignoffKindCapability, 0, want, at)
	if err != nil {
		return capability.Revision{}, err
	}
	if by := strings.TrimSpace(rev.ProposedBy); by != "" && strings.TrimSpace(v.operator.Handle) == by {
		return capability.Revision{}, fmt.Errorf("%w: the proposer %q cannot reload its own revision", ErrSignoffRefused, rev.ProposedBy)
	}
	row, err := v.input(envelope)
	if err != nil {
		return capability.Revision{}, err
	}
	sf, err := NewSignoffs(s.pool).Insert(ctx, tx, row)
	if err != nil {
		return capability.Revision{}, err
	}
	if want.PreviousRevisionID != 0 {
		if _, err := tx.Exec(ctx, `UPDATE harness.capability_revisions SET status = 'superseded' WHERE id = $1 AND status = 'active'`, want.PreviousRevisionID); err != nil {
			return capability.Revision{}, fmt.Errorf("supersede capability revision %d: %w", want.PreviousRevisionID, err)
		}
	}
	var prev *int64
	if want.PreviousRevisionID != 0 {
		p := want.PreviousRevisionID
		prev = &p
	}
	updated, err := scanCapabilityRevision(tx.QueryRow(ctx, `
		UPDATE harness.capability_revisions
		SET status = 'active', previous_revision_id = $2, decided_at = $3, decided_by = $4, signoff_id = $5
		WHERE id = $1
		RETURNING `+capabilityRevisionColumns, id, prev, at, v.operator.Handle, sf.ID))
	if err != nil {
		return capability.Revision{}, fmt.Errorf("activate capability revision %d: %w", id, err)
	}
	if err := tx.Commit(ctx); err != nil {
		return capability.Revision{}, fmt.Errorf("commit capability reload: %w", err)
	}
	return updated, nil
}

// Reject closes a staged revision as rejected.
func (s *CapabilityRevisions) Reject(ctx context.Context, id int64, by, note string) (capability.Revision, error) {
	if s == nil {
		return capability.Revision{}, errors.New("capability revisions store: postgres not configured")
	}
	by = strings.TrimSpace(by)
	if by == "" {
		by = "operator"
	}
	now := time.Now()
	rev, err := scanCapabilityRevision(s.pool.QueryRow(ctx, `
		UPDATE harness.capability_revisions
		SET status = 'rejected', decided_at = $2, decided_by = $3, note = $4
		WHERE id = $1 AND status = 'staged'
		RETURNING `+capabilityRevisionColumns, id, now, by, note))
	if errors.Is(err, ErrNotFound) {
		return capability.Revision{}, fmt.Errorf("capability revision %d %w: it is not staged", id, ErrNotFound)
	}
	return rev, err
}

// RestoreAfterFailed records that an activated revision failed to swap in and
// restores the previous active revision. It is called automatically by the
// service when the runtime refuses an apply.
func (s *CapabilityRevisions) RestoreAfterFailed(ctx context.Context, id int64, by, note string) (capability.Revision, error) {
	if s == nil {
		return capability.Revision{}, errors.New("capability revisions store: postgres not configured")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return capability.Revision{}, fmt.Errorf("begin capability rollback: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rev, err := s.get(ctx, tx, id, " FOR UPDATE")
	if err != nil {
		return capability.Revision{}, err
	}
	if rev.Status != capability.StatusActive {
		return capability.Revision{}, fmt.Errorf("capability revision %d is %s, not active", id, rev.Status)
	}
	by = strings.TrimSpace(by)
	if by == "" {
		by = "capability layer"
	}
	updated, err := scanCapabilityRevision(tx.QueryRow(ctx, `
		UPDATE harness.capability_revisions
		SET status = 'failed', decided_at = $2, decided_by = $3, note = $4
		WHERE id = $1
		RETURNING `+capabilityRevisionColumns, id, time.Now(), by, note))
	if err != nil {
		return capability.Revision{}, err
	}
	if rev.PreviousRevisionID != nil {
		if _, err := tx.Exec(ctx, `UPDATE harness.capability_revisions SET status = 'active' WHERE id = $1 AND status = 'superseded'`, *rev.PreviousRevisionID); err != nil {
			return capability.Revision{}, fmt.Errorf("restore capability revision %d: %w", *rev.PreviousRevisionID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return capability.Revision{}, fmt.Errorf("commit capability rollback: %w", err)
	}
	return updated, nil
}

// Rollback undoes an active revision, restoring the previous one.
func (s *CapabilityRevisions) Rollback(ctx context.Context, id int64, by, note string) (capability.Revision, error) {
	if s == nil {
		return capability.Revision{}, errors.New("capability revisions store: postgres not configured")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return capability.Revision{}, fmt.Errorf("begin capability rollback: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rev, err := s.get(ctx, tx, id, " FOR UPDATE")
	if err != nil {
		return capability.Revision{}, err
	}
	if rev.Status != capability.StatusActive {
		return capability.Revision{}, fmt.Errorf("capability revision %d %w: it is %s, not active", id, ErrNotFound, rev.Status)
	}
	by = strings.TrimSpace(by)
	if by == "" {
		by = "operator"
	}
	updated, err := scanCapabilityRevision(tx.QueryRow(ctx, `
		UPDATE harness.capability_revisions
		SET status = 'rolled_back', decided_at = $2, decided_by = $3, note = $4
		WHERE id = $1
		RETURNING `+capabilityRevisionColumns, id, time.Now(), by, note))
	if err != nil {
		return capability.Revision{}, err
	}
	if rev.PreviousRevisionID != nil {
		if _, err := tx.Exec(ctx, `UPDATE harness.capability_revisions SET status = 'active' WHERE id = $1 AND status = 'superseded'`, *rev.PreviousRevisionID); err != nil {
			return capability.Revision{}, fmt.Errorf("restore capability revision %d: %w", *rev.PreviousRevisionID, err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return capability.Revision{}, fmt.Errorf("commit capability rollback: %w", err)
	}
	return updated, nil
}

var _ capability.Backend = (*CapabilityRevisions)(nil)
