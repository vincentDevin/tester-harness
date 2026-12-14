package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type PayloadArtifacts struct {
	pool *Pool
}

func NewPayloadArtifacts(pool *Pool) *PayloadArtifacts {
	if pool == nil {
		return nil
	}
	return &PayloadArtifacts{pool: pool}
}

const (
	PayloadPlanned = "planned"

	PayloadGenerated = "generated"

	PayloadRefused = "refused"
)

type PayloadArtifact struct {
	ID           int64  `json:"id"`
	EngagementID int64  `json:"engagement_id"`
	TargetAsset  string `json:"target_asset"`

	Payload string         `json:"payload"`
	Format  string         `json:"format"`
	Options map[string]any `json:"options"`

	AuthorizationID   *int64 `json:"authorization_id,omitempty"`
	ApprovalRequestID *int64 `json:"approval_request_id,omitempty"`
	PlanAttemptID     *int64 `json:"plan_attempt_id,omitempty"`
	PolicyDecision    string `json:"policy_decision,omitempty"`

	ArtifactSHA256 string `json:"artifact_sha256,omitempty"`
	ArtifactBytes  *int64 `json:"artifact_bytes,omitempty"`
	// DigestBasis says what ArtifactSHA256 is a digest of: the artifact file
	// ("artifact") or, for builds recorded before that, the generator's text
	// output ("generator_output").
	DigestBasis string `json:"digest_basis,omitempty"`

	Deconfliction map[string]any `json:"deconfliction"`

	Status    string    `json:"status"`
	Operator  string    `json:"operator,omitempty"`
	Notes     string    `json:"notes,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

func (p PayloadArtifact) Built() bool { return p.Status == PayloadGenerated }

const payloadColumns = `
	id, engagement_id, target_asset, payload, format, options,
	authorization_id, approval_request_id, plan_attempt_id, policy_decision,
	artifact_sha256, artifact_bytes, deconfliction, status, operator, notes, created_at,
	COALESCE(digest_basis, '')`

type RecordPayloadInput struct {
	EngagementID int64
	TargetAsset  string
	Payload      string
	Format       string

	Options map[string]any

	AuthorizationID   *int64
	ApprovalRequestID *int64
	PlanAttemptID     *int64
	PolicyDecision    string

	ArtifactSHA256 string
	ArtifactBytes  *int64
	Deconfliction  map[string]any

	Status string
	// Operator is who approved the build; empty takes the approval's decider.
	Operator string
	Notes    string
	// Artifact describes the blob at ArtifactSHA256; it is recorded in the
	// evidence index in the same transaction as the row.
	Artifact *EvidenceBlob
}

func (s *PayloadArtifacts) Record(ctx context.Context, in RecordPayloadInput) (PayloadArtifact, error) {
	if s == nil {
		return PayloadArtifact{}, errors.New("payload artifacts store: postgres not configured")
	}
	if in.EngagementID == 0 {
		return PayloadArtifact{}, errors.New("engagement_id is required: a payload nothing can attribute is not a record")
	}
	if strings.TrimSpace(in.Status) == "" {
		return PayloadArtifact{}, errors.New("status is required")
	}

	options := in.Options
	if options == nil {
		options = map[string]any{}
	}
	optionsJSON, err := json.Marshal(options)
	if err != nil {
		optionsJSON = []byte(`{}`)
	}
	decon := in.Deconfliction
	if decon == nil {
		decon = map[string]any{}
	}
	deconJSON, err := json.Marshal(decon)
	if err != nil {
		deconJSON = []byte(`{}`)
	}

	const q = `
		INSERT INTO harness.payload_artifacts
			(engagement_id, target_asset, payload, format, options,
			 authorization_id, approval_request_id, plan_attempt_id, policy_decision,
			 artifact_sha256, artifact_bytes, deconfliction, status, operator, notes, digest_basis)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
			COALESCE(NULLIF($14, ''), (SELECT decided_by FROM harness.approval_requests WHERE id = $7), ''), $15,
			CASE WHEN $10::text IS NULL THEN NULL ELSE 'artifact' END)
		RETURNING ` + payloadColumns

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return PayloadArtifact{}, fmt.Errorf("record payload artifact: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	rec, err := scanPayload(tx.QueryRow(ctx, q,
		in.EngagementID, strings.TrimSpace(in.TargetAsset), strings.TrimSpace(in.Payload),
		strings.TrimSpace(in.Format), optionsJSON,
		in.AuthorizationID, in.ApprovalRequestID, in.PlanAttemptID, in.PolicyDecision,
		nullIfEmpty(in.ArtifactSHA256), in.ArtifactBytes, deconJSON,
		in.Status, in.Operator, in.Notes))
	if err != nil {
		return PayloadArtifact{}, fmt.Errorf("record payload artifact: %w", err)
	}
	if in.Artifact != nil {
		if err := recordEvidence(ctx, tx, *in.Artifact, EvidenceRef{
			EngagementID: in.EngagementID, Kind: EvidenceKindPayload,
			RefTable: EvidenceRefPayloadArtifacts, RefID: strconv.FormatInt(rec.ID, 10),
		}); err != nil {
			return PayloadArtifact{}, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return PayloadArtifact{}, fmt.Errorf("record payload artifact: commit: %w", err)
	}
	return rec, nil
}

func (s *PayloadArtifacts) ListForEngagement(ctx context.Context, engagementID int64, limit int) ([]PayloadArtifact, error) {
	if s == nil {
		return nil, errors.New("payload artifacts store: postgres not configured")
	}
	q := `SELECT ` + payloadColumns + `
		FROM harness.payload_artifacts
		WHERE engagement_id = $1
		ORDER BY created_at DESC, id DESC`
	args := []any{engagementID}
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}
	return s.query(ctx, q, args...)
}

// ListRecent returns the most recent payload artifacts across all engagements,
// for the read-only operator dashboard's payload archive.
func (s *PayloadArtifacts) ListRecent(ctx context.Context, limit int) ([]PayloadArtifact, error) {
	if s == nil {
		return nil, errors.New("payload artifacts store: postgres not configured")
	}
	if limit <= 0 {
		limit = 100
	}
	return s.query(ctx, `SELECT `+payloadColumns+`
		FROM harness.payload_artifacts
		ORDER BY created_at DESC, id DESC
		LIMIT $1`, limit)
}

func (s *PayloadArtifacts) query(ctx context.Context, q string, args ...any) ([]PayloadArtifact, error) {
	return collect(ctx, s.pool, "list payload artifacts", scanPayload, q, args...)
}

func scanPayload(row pgx.Row) (PayloadArtifact, error) {
	var (
		p          PayloadArtifact
		optionsRaw []byte
		deconRaw   []byte
		sha        *string
	)
	if err := row.Scan(
		&p.ID, &p.EngagementID, &p.TargetAsset, &p.Payload, &p.Format, &optionsRaw,
		&p.AuthorizationID, &p.ApprovalRequestID, &p.PlanAttemptID, &p.PolicyDecision,
		&sha, &p.ArtifactBytes, &deconRaw, &p.Status, &p.Operator, &p.Notes, &p.CreatedAt,
		&p.DigestBasis,
	); err != nil {
		return PayloadArtifact{}, err
	}
	if sha != nil {
		p.ArtifactSHA256 = *sha
	}
	p.Options = decodeJSONMap(optionsRaw)
	p.Deconfliction = decodeJSONMap(deconRaw)
	return p, nil
}

func decodeJSONMap(raw []byte) map[string]any {
	out := map[string]any{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}
