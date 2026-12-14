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

// The structured results of native protocol-probe tools, and the table that
// cites their evidence documents.
const (
	EvidenceKindProtocolProbe       = "protocol_probe"
	EvidenceRefProtocolProbeResults = "protocol_probe_results"
)

// ProtocolProbeResults indexes the structured results of an engagement's
// native protocol-probe tool runs (h2-resilience, h2-smuggle, grpc-fuzz),
// which drive the wire directly and so leave nothing in http_exchanges.
type ProtocolProbeResults struct{ pool *Pool }

// NewProtocolProbeResults returns the store over pool, or nil without one.
func NewProtocolProbeResults(pool *Pool) *ProtocolProbeResults {
	if pool == nil {
		return nil
	}
	return &ProtocolProbeResults{pool: pool}
}

// ProtocolProbeResult is one recorded result. Detail is the full typed result
// as the tool produced it; its document is the evidence blob EvidenceSHA256
// names. Class is the probe's class, technique or method, and Verdict the
// tool's own verdict.
type ProtocolProbeResult struct {
	ID             int64           `json:"id"`
	EngagementID   int64           `json:"engagement_id"`
	ExecutionID    string          `json:"execution_id"`
	Tool           string          `json:"tool"`
	Target         string          `json:"target,omitempty"`
	Protocol       string          `json:"protocol,omitempty"`
	Class          string          `json:"class,omitempty"`
	Verdict        string          `json:"verdict,omitempty"`
	Detail         json.RawMessage `json:"detail"`
	EvidenceSHA256 string          `json:"evidence_sha256"`
	CreatedAt      time.Time       `json:"created_at"`
}

// RecordProtocolProbeInput is one result to index, with the evidence document
// that holds its full typed form.
type RecordProtocolProbeInput struct {
	EngagementID int64
	ExecutionID  string
	Tool         string
	Target       string
	Protocol     string
	Class        string
	Verdict      string
	Detail       json.RawMessage
	Evidence     EvidenceBlob
}

// Record indexes a result and its evidence document, once: a result already
// recorded for the engagement's execution reports false and changes nothing.
func (s *ProtocolProbeResults) Record(ctx context.Context, in RecordProtocolProbeInput) (bool, error) {
	if s == nil {
		return false, errors.New("protocol probe results store: postgres not configured")
	}
	switch {
	case in.EngagementID == 0:
		return false, errors.New("a protocol probe result needs an engagement")
	case strings.TrimSpace(in.ExecutionID) == "" || strings.TrimSpace(in.Tool) == "":
		return false, errors.New("a protocol probe result needs its execution id and tool")
	case in.Evidence.SHA256 == "":
		return false, errors.New("a protocol probe result needs its evidence document")
	case !json.Valid(in.Detail):
		return false, errors.New("a protocol probe result needs its detail as JSON")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("record protocol probe result: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO harness.protocol_probe_results
			(engagement_id, execution_id, tool, target, protocol, class, verdict, detail, evidence_sha256)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (engagement_id, execution_id) DO NOTHING
		RETURNING id`,
		in.EngagementID, in.ExecutionID, in.Tool, in.Target, in.Protocol, in.Class, in.Verdict,
		[]byte(in.Detail), in.Evidence.SHA256).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("record protocol probe result: %w", err)
	}
	if err := recordEvidence(ctx, tx, in.Evidence, EvidenceRef{
		EngagementID: in.EngagementID, Kind: EvidenceKindProtocolProbe,
		RefTable: EvidenceRefProtocolProbeResults, RefID: strconv.FormatInt(id, 10),
	}); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("record protocol probe result: commit: %w", err)
	}
	return true, nil
}

const protocolProbeColumns = `
	id, engagement_id, execution_id, tool, target, protocol, class, verdict, detail, evidence_sha256, created_at`

// ListForEngagement lists an engagement's protocol-probe results, newest
// first.
func (s *ProtocolProbeResults) ListForEngagement(ctx context.Context, engagementID int64, limit int) ([]ProtocolProbeResult, error) {
	if s == nil {
		return nil, errors.New("protocol probe results store: postgres not configured")
	}
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	return collect(ctx, s.pool, "list protocol probe results", scanProtocolProbe, `
		SELECT `+protocolProbeColumns+`
		FROM harness.protocol_probe_results
		WHERE engagement_id = $1
		ORDER BY created_at DESC, id DESC
		LIMIT $2`, engagementID, limit)
}

func scanProtocolProbe(row pgx.Row) (ProtocolProbeResult, error) {
	var r ProtocolProbeResult
	var detail []byte
	if err := row.Scan(
		&r.ID, &r.EngagementID, &r.ExecutionID, &r.Tool, &r.Target, &r.Protocol,
		&r.Class, &r.Verdict, &detail, &r.EvidenceSHA256, &r.CreatedAt,
	); err != nil {
		return ProtocolProbeResult{}, err
	}
	r.Detail = json.RawMessage(detail)
	return r, nil
}
