package postgres

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Evidence from captured HTTP: the exchange documents, and the tables that
// cite them.
const (
	EvidenceKindHTTPExchange  = "http_exchange"
	EvidenceRefHTTPExchanges  = "http_exchanges"
	ExecutionMatchSole        = "sole"
	ExecutionMatchOverlap     = "overlap"
	ExecutionMatchNone        = "none"
	maxHTTPExchangeErrorBytes = 1024
)

// HTTPExchanges indexes the HTTP exchanges an engagement's tools made through
// its capture proxy.
type HTTPExchanges struct{ pool *Pool }

// NewHTTPExchanges returns the store over pool, or nil without one.
func NewHTTPExchanges(pool *Pool) *HTTPExchanges {
	if pool == nil {
		return nil
	}
	return &HTTPExchanges{pool: pool}
}

// HTTPExchange is one indexed exchange. Its full record is the evidence
// document EvidenceSHA256 names. Protocol is what the client spoke, and
// GRPCStatus the status a gRPC call ended with.
type HTTPExchange struct {
	ID             int64  `json:"id"`
	EngagementID   int64  `json:"engagement_id"`
	CaptureID      string `json:"capture_id"`
	ExecutionID    string `json:"execution_id,omitempty"`
	ExecutionMatch string `json:"execution_match"`
	Protocol       string `json:"protocol,omitempty"`
	// ConnID names the connection the exchange rode on; the exchanges of one
	// HTTP/2 connection share it.
	ConnID         string    `json:"conn_id,omitempty"`
	Method         string    `json:"method,omitempty"`
	Host           string    `json:"host"`
	Path           string    `json:"path,omitempty"`
	Status         *int      `json:"status,omitempty"`
	GRPCStatus     *int      `json:"grpc_status,omitempty"`
	StartedAt      time.Time `json:"started_at"`
	DurationMS     int       `json:"duration_ms"`
	Tunnelled      bool      `json:"tunnelled"`
	Error          string    `json:"error,omitempty"`
	EvidenceSHA256 string    `json:"evidence_sha256"`
}

// RecordHTTPExchangeInput is an exchange to index, with its document and any
// body kept as a blob of its own.
type RecordHTTPExchangeInput struct {
	HTTPExchange
	Document EvidenceBlob
	Bodies   []EvidenceBlob
}

// Record indexes an exchange and the evidence it produced, once: a capture id
// already recorded for the engagement reports false and changes nothing.
func (h *HTTPExchanges) Record(ctx context.Context, in RecordHTTPExchangeInput) (bool, error) {
	if h == nil {
		return false, errors.New("http exchanges store: postgres not configured")
	}
	switch {
	case in.EngagementID == 0:
		return false, errors.New("an http exchange needs an engagement")
	case strings.TrimSpace(in.CaptureID) == "" || strings.TrimSpace(in.Host) == "":
		return false, errors.New("an http exchange needs its capture id and host")
	case in.Document.SHA256 == "" || in.Document.SHA256 != in.EvidenceSHA256:
		return false, errors.New("an http exchange needs its evidence document")
	}
	match := in.ExecutionMatch
	if in.ExecutionID == "" {
		match = ExecutionMatchNone
	} else if match != ExecutionMatchSole && match != ExecutionMatchOverlap {
		return false, fmt.Errorf("execution match %q is not sole or overlap", match)
	}
	errText := in.Error
	if len(errText) > maxHTTPExchangeErrorBytes {
		errText = errText[:maxHTTPExchangeErrorBytes]
	}
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return false, fmt.Errorf("record http exchange: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id int64
	err = tx.QueryRow(ctx, `
		INSERT INTO harness.http_exchanges
			(engagement_id, capture_id, execution_id, execution_match, method, host, path, status,
			 started_at, duration_ms, tunnelled, error, evidence_sha256, protocol, grpc_status, conn_id)
		VALUES ($1, $2, NULLIF($3, ''), $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
		ON CONFLICT (engagement_id, capture_id) DO NOTHING
		RETURNING id`,
		in.EngagementID, in.CaptureID, in.ExecutionID, match, in.Method, in.Host, in.Path, in.Status,
		in.StartedAt, in.DurationMS, in.Tunnelled, errText, in.EvidenceSHA256, in.Protocol, in.GRPCStatus, in.ConnID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("record http exchange: %w", err)
	}
	ref := EvidenceRef{EngagementID: in.EngagementID, Kind: EvidenceKindHTTPExchange,
		RefTable: EvidenceRefHTTPExchanges, RefID: strconv.FormatInt(id, 10)}
	for _, b := range append([]EvidenceBlob{in.Document}, in.Bodies...) {
		if err := recordEvidence(ctx, tx, b, ref); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, fmt.Errorf("record http exchange: commit: %w", err)
	}
	return true, nil
}

// Findings cite the evidence that proves them.
const (
	EvidenceBasisCited         = "cited"
	EvidenceRefVulnerabilities = "vulnerabilities"
	defaultHTTPExchangeLimit   = 50
	maxHTTPExchangeLimit       = 500
)

// ListHTTPExchangesInput narrows an engagement's exchanges: a host, a path
// prefix, a status, the tool run they came from and the protocol the client
// spoke, each optional.
type ListHTTPExchangesInput struct {
	EngagementID int64
	Host         string
	PathPrefix   string
	Status       int
	ExecutionID  string
	Protocol     string
	Limit        int
}

const httpExchangeColumns = `id, engagement_id, capture_id, COALESCE(execution_id, ''), execution_match, protocol, method, host, path,
	status, grpc_status, started_at, duration_ms, tunnelled, error, evidence_sha256, conn_id`

// List returns the engagement's exchanges that match, oldest first.
func (h *HTTPExchanges) List(ctx context.Context, in ListHTTPExchangesInput) ([]HTTPExchange, error) {
	if h == nil {
		return nil, errors.New("http exchanges store: postgres not configured")
	}
	limit := in.Limit
	if limit <= 0 {
		limit = defaultHTTPExchangeLimit
	}
	limit = min(limit, maxHTTPExchangeLimit)
	return h.query(ctx, `SELECT `+httpExchangeColumns+` FROM harness.http_exchanges
		WHERE engagement_id = $1
		  AND ($2 = '' OR lower(host) = lower($2))
		  AND ($3 = '' OR starts_with(path, $3))
		  AND ($4 = 0 OR status = $4)
		  AND ($5 = '' OR execution_id = $5)
		  AND ($6 = '' OR protocol = $6)
		ORDER BY started_at, id LIMIT $7`,
		in.EngagementID, strings.TrimSpace(in.Host), in.PathPrefix, in.Status, in.ExecutionID, strings.TrimSpace(in.Protocol), limit)
}

// Of returns those of ids that are the engagement's exchanges.
func (h *HTTPExchanges) Of(ctx context.Context, engagementID int64, ids []int64) ([]HTTPExchange, error) {
	if h == nil {
		return nil, errors.New("http exchanges store: postgres not configured")
	}
	return h.query(ctx, `SELECT `+httpExchangeColumns+` FROM harness.http_exchanges
		WHERE engagement_id = $1 AND id = ANY($2) ORDER BY id`, engagementID, ids)
}

// Cite records that the finding cites the engagement's exchanges among ids,
// and reports how many it cites.
func (h *HTTPExchanges) Cite(ctx context.Context, engagementID, findingID int64, ids []int64) (int, error) {
	if h == nil {
		return 0, errors.New("http exchanges store: postgres not configured")
	}
	tag, err := h.pool.Exec(ctx, `
		INSERT INTO harness.evidence_refs (sha256, engagement_id, kind, ref_table, ref_id, basis)
		SELECT x.evidence_sha256, x.engagement_id, $3, $4, $5, $6
		  FROM harness.http_exchanges x
		 WHERE x.engagement_id = $1 AND x.id = ANY($2)
		ON CONFLICT DO NOTHING`,
		engagementID, ids, EvidenceKindHTTPExchange, EvidenceRefVulnerabilities, strconv.FormatInt(findingID, 10), EvidenceBasisCited)
	if err != nil {
		return 0, fmt.Errorf("cite http exchanges: %w", err)
	}
	return int(tag.RowsAffected()), nil
}

func (h *HTTPExchanges) query(ctx context.Context, q string, args ...any) ([]HTTPExchange, error) {
	return collect(ctx, h.pool, "read http exchanges", func(r pgx.Row) (x HTTPExchange, err error) {
		err = r.Scan(&x.ID, &x.EngagementID, &x.CaptureID, &x.ExecutionID, &x.ExecutionMatch, &x.Protocol, &x.Method, &x.Host, &x.Path,
			&x.Status, &x.GRPCStatus, &x.StartedAt, &x.DurationMS, &x.Tunnelled, &x.Error, &x.EvidenceSHA256, &x.ConnID)
		return x, err
	}, q, args...)
}

// CitedBy returns the exchanges a finding cites, oldest first.
func (h *HTTPExchanges) CitedBy(ctx context.Context, findingID int64) ([]HTTPExchange, error) {
	if h == nil {
		return nil, errors.New("http exchanges store: postgres not configured")
	}
	return h.query(ctx, `SELECT `+httpExchangeColumns+` FROM harness.http_exchanges x
		WHERE EXISTS (SELECT 1 FROM harness.evidence_refs r
			WHERE r.ref_table = $2 AND r.ref_id = $1 AND r.basis = $3 AND r.kind = $4
			  AND r.sha256 = x.evidence_sha256 AND r.engagement_id = x.engagement_id)
		ORDER BY started_at, id`, strconv.FormatInt(findingID, 10), EvidenceRefVulnerabilities, EvidenceBasisCited, EvidenceKindHTTPExchange)
}
