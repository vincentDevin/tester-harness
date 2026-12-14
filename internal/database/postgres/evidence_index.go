package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// EvidenceBlob describes a stored evidence blob as the evidence store
// returned it.
type EvidenceBlob struct {
	SHA256    string
	Bytes     int64
	MediaType string
	Truncated bool
	Redacted  bool
}

// Evidence kinds, the tables a reference may come from, and how strongly a
// reference ties the row to the blob.
const (
	EvidenceKindToolOutput = "tool_output"
	EvidenceKindProof      = "proof"
	EvidenceKindPayload    = "payload"
	EvidenceKindReport     = "report"
	EvidenceKindScreenshot = "screenshot"
	EvidenceKindPoC        = "poc"

	EvidenceRefToolRuns         = "tool_runs"
	EvidenceRefExploitAttempts  = "exploit_attempts"
	EvidenceRefPayloadArtifacts = "payload_artifacts"
	EvidenceRefEngagements      = "engagements"
	EvidenceRefPoCArtifacts     = "poc_artifacts"

	EvidenceBasisProduced = "produced"
)

// EvidenceRef ties a blob to the row that cites it.
type EvidenceRef struct {
	EngagementID int64
	Kind         string
	RefTable     string
	RefID        string
	Basis        string
}

// EvidenceIndex records evidence that no other row's write carries: a
// rendered report, cited by its engagement.
type EvidenceIndex struct{ pool *Pool }

// NewEvidenceIndex returns the index over pool, or nil without one.
func NewEvidenceIndex(pool *Pool) *EvidenceIndex {
	if pool == nil {
		return nil
	}
	return &EvidenceIndex{pool: pool}
}

// Record records a blob and one reference to it.
func (x *EvidenceIndex) Record(ctx context.Context, b EvidenceBlob, r EvidenceRef) error {
	if x == nil {
		return errors.New("evidence index: postgres not configured")
	}
	tx, err := x.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("record evidence: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := recordEvidence(ctx, tx, b, r); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("record evidence: commit: %w", err)
	}
	return nil
}

// recordEvidence records a blob and one reference to it inside the citing
// row's transaction, so neither exists without the other. A blob seen before
// keeps its size and type; it counts as redacted if any write was.
func recordEvidence(ctx context.Context, tx pgx.Tx, b EvidenceBlob, r EvidenceRef) error {
	if r.Basis == "" {
		r.Basis = EvidenceBasisProduced
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO harness.evidence_blobs (sha256, bytes, media_type, truncated, redacted)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5)
		ON CONFLICT (sha256) DO UPDATE SET
			bytes      = COALESCE(evidence_blobs.bytes, EXCLUDED.bytes),
			media_type = COALESCE(evidence_blobs.media_type, EXCLUDED.media_type),
			truncated  = COALESCE(evidence_blobs.truncated, EXCLUDED.truncated),
			redacted   = COALESCE(evidence_blobs.redacted, false) OR EXCLUDED.redacted`,
		b.SHA256, b.Bytes, b.MediaType, b.Truncated, b.Redacted); err != nil {
		return fmt.Errorf("record evidence blob: %w", err)
	}
	if _, err := tx.Exec(ctx, `
		INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT DO NOTHING`,
		b.SHA256, r.EngagementID, r.Kind, r.RefTable, r.RefID, r.Basis); err != nil {
		return fmt.Errorf("record evidence reference: %w", err)
	}
	return nil
}

// EvidenceEntry is one reference in an engagement's evidence list, with what
// the index knows about its blob (nothing, for blobs recorded before it).
type EvidenceEntry struct {
	SHA256    string    `json:"sha256"`
	Kind      string    `json:"kind"`
	RefTable  string    `json:"ref_table"`
	RefID     string    `json:"ref_id"`
	Basis     string    `json:"basis"`
	Bytes     *int64    `json:"bytes,omitempty"`
	MediaType string    `json:"media_type,omitempty"`
	Truncated *bool     `json:"truncated,omitempty"`
	Redacted  *bool     `json:"redacted,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// ForEngagement lists an engagement's evidence references, newest first.
func (x *EvidenceIndex) ForEngagement(ctx context.Context, engagementID int64, limit int) ([]EvidenceEntry, error) {
	if x == nil {
		return nil, errors.New("evidence index: postgres not configured")
	}
	if limit <= 0 || limit > 1000 {
		limit = 1000
	}
	return collect(ctx, x.pool, "list evidence", scanEvidenceEntry, `
		SELECT r.sha256, r.kind, r.ref_table, r.ref_id, r.basis, b.bytes, COALESCE(b.media_type, ''), b.truncated, b.redacted, r.created_at
		FROM harness.evidence_refs r JOIN harness.evidence_blobs b USING (sha256)
		WHERE r.engagement_id = $1 ORDER BY r.created_at DESC, r.id DESC LIMIT $2`, engagementID, limit)
}

func scanEvidenceEntry(row pgx.Row) (e EvidenceEntry, err error) {
	err = row.Scan(&e.SHA256, &e.Kind, &e.RefTable, &e.RefID, &e.Basis, &e.Bytes, &e.MediaType, &e.Truncated, &e.Redacted, &e.CreatedAt)
	return e, err
}

// ForFinding lists the evidence of a kind that a finding cites, oldest
// first.
func (x *EvidenceIndex) ForFinding(ctx context.Context, findingID int64, kind string) ([]EvidenceEntry, error) {
	if x == nil {
		return nil, errors.New("evidence index: postgres not configured")
	}
	return collect(ctx, x.pool, "list a finding's evidence", scanEvidenceEntry, `
		SELECT r.sha256, r.kind, r.ref_table, r.ref_id, r.basis, b.bytes, COALESCE(b.media_type, ''), b.truncated, b.redacted, r.created_at
		FROM harness.evidence_refs r JOIN harness.evidence_blobs b USING (sha256)
		WHERE r.ref_table = 'vulnerabilities' AND r.ref_id = $1 AND r.kind = $2 ORDER BY r.created_at, r.id`,
		strconv.FormatInt(findingID, 10), kind)
}

// Cited returns what the index knows about a blob, and false when no row
// cites it: an uncited blob is not served.
func (x *EvidenceIndex) Cited(ctx context.Context, sha string) (EvidenceBlob, bool, error) {
	if x == nil {
		return EvidenceBlob{}, false, errors.New("evidence index: postgres not configured")
	}
	var b EvidenceBlob
	var bytes *int64
	var truncated, redacted *bool
	err := x.pool.QueryRow(ctx, `
		SELECT b.sha256, b.bytes, COALESCE(b.media_type, ''), b.truncated, b.redacted
		FROM harness.evidence_blobs b
		WHERE b.sha256 = $1 AND EXISTS (SELECT 1 FROM harness.evidence_refs r WHERE r.sha256 = b.sha256)`, sha).
		Scan(&b.SHA256, &bytes, &b.MediaType, &truncated, &redacted)
	if errors.Is(err, pgx.ErrNoRows) {
		return EvidenceBlob{}, false, nil
	}
	if err != nil {
		return EvidenceBlob{}, false, fmt.Errorf("look up evidence: %w", err)
	}
	if bytes != nil {
		b.Bytes = *bytes
	}
	b.Truncated, b.Redacted = truncated != nil && *truncated, redacted != nil && *redacted
	return b, true, nil
}

// Sizes returns the recorded size of each blob the index knows one for.
func (x *EvidenceIndex) Sizes(ctx context.Context, shas []string) (map[string]int64, error) {
	out := map[string]int64{}
	if x == nil || len(shas) == 0 {
		return out, nil
	}
	rows, err := x.pool.Query(ctx, `SELECT sha256, bytes FROM harness.evidence_blobs WHERE sha256 = ANY($1) AND bytes IS NOT NULL`, shas)
	if err != nil {
		return nil, fmt.Errorf("evidence sizes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sha string
		var n int64
		if err := rows.Scan(&sha, &n); err != nil {
			return nil, fmt.Errorf("scan evidence size: %w", err)
		}
		out[sha] = n
	}
	return out, rows.Err()
}

// CitedSet reports, for retention, every blob some row still cites.
func (x *EvidenceIndex) CitedSet(ctx context.Context) (map[string]struct{}, error) {
	if x == nil {
		return nil, errors.New("evidence index: postgres not configured")
	}
	rows, err := x.pool.Query(ctx, `SELECT DISTINCT sha256 FROM harness.evidence_refs`)
	if err != nil {
		return nil, fmt.Errorf("cited evidence: %w", err)
	}
	defer rows.Close()
	out := map[string]struct{}{}
	for rows.Next() {
		var sha string
		if err := rows.Scan(&sha); err != nil {
			return nil, fmt.Errorf("scan cited evidence: %w", err)
		}
		out[sha] = struct{}{}
	}
	return out, rows.Err()
}

// ForgetUncited drops index rows for blobs nothing cites any more (their
// engagement was deleted) once they are older than minAge.
func (x *EvidenceIndex) ForgetUncited(ctx context.Context, minAge time.Duration) (int64, error) {
	if x == nil {
		return 0, errors.New("evidence index: postgres not configured")
	}
	tag, err := x.pool.Exec(ctx, `
		DELETE FROM harness.evidence_blobs b
		WHERE b.created_at < now() - $1::interval
		  AND NOT EXISTS (SELECT 1 FROM harness.evidence_refs r WHERE r.sha256 = b.sha256)`,
		fmt.Sprintf("%d seconds", int64(minAge.Seconds())))
	if err != nil {
		return 0, fmt.Errorf("forget uncited evidence: %w", err)
	}
	return tag.RowsAffected(), nil
}
