package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/attck/toolmap"

	"github.com/jackc/pgx/v5"
)

type ToolRuns struct {
	pool *Pool
}

func NewToolRuns(pool *Pool) *ToolRuns {
	if pool == nil {
		return nil
	}
	return &ToolRuns{pool: pool}
}

type ToolRun struct {
	ID           int64          `json:"id"`
	EngagementID int64          `json:"engagement_id"`
	ToolName     string         `json:"tool_name"`
	Args         map[string]any `json:"args"`
	ExecutionID  string         `json:"execution_id,omitempty"`

	StdoutAddress string    `json:"stdout_path,omitempty"`
	StderrAddress string    `json:"stderr_path,omitempty"`
	ExitCode      *int      `json:"exit_code,omitempty"`
	DurationMS    int       `json:"duration_ms"`
	FindingIDs    []int64   `json:"finding_ids"`
	CreatedAt     time.Time `json:"created_at"`
}

type RecordToolRunInput struct {
	EngagementID  int64
	ToolName      string
	ExecutionID   string
	Args          map[string]any
	Asset         string
	StdoutAddress string
	StderrAddress string
	ExitCode      *int
	DurationMS    int
	// Stdout describes the blob at StdoutAddress; when set, it is recorded in
	// the evidence index in the same transaction as the run.
	Stdout *EvidenceBlob
}

func (t *ToolRuns) Record(ctx context.Context, in RecordToolRunInput) (int64, error) {
	if t == nil {
		return 0, errors.New("tool runs store: postgres not configured")
	}
	if in.EngagementID == 0 {
		return 0, errors.New("engagement_id is required: a tool run with no engagement is not evidence")
	}
	if strings.TrimSpace(in.ToolName) == "" {
		return 0, errors.New("tool_name is required")
	}

	args := in.Args
	if args == nil {
		args = map[string]any{}
	}
	argsJSON, err := json.Marshal(args)
	if err != nil {

		argsJSON = []byte(`{}`)
	}

	const q = `
		INSERT INTO harness.tool_runs
			(engagement_id, tool_name, args, stdout_path, stderr_path, exit_code, duration_ms, execution_id)
		VALUES ($1, $2, $3, NULLIF($4, ''), NULLIF($5, ''), $6, $7, NULLIF($8, ''))
		RETURNING id
	`
	tx, err := t.pool.Begin(ctx)
	if err != nil {
		return 0, fmt.Errorf("insert tool run: begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var id int64
	if err := tx.QueryRow(ctx, q,
		in.EngagementID, in.ToolName, argsJSON,
		in.StdoutAddress, in.StderrAddress, in.ExitCode, in.DurationMS, in.ExecutionID,
	).Scan(&id); err != nil {
		return 0, fmt.Errorf("insert tool run: %w", err)
	}
	if in.Stdout != nil {
		if err := recordEvidence(ctx, tx, *in.Stdout, EvidenceRef{
			EngagementID: in.EngagementID, Kind: EvidenceKindToolOutput,
			RefTable: EvidenceRefToolRuns, RefID: strconv.FormatInt(id, 10),
		}); err != nil {
			return 0, err
		}
	}
	// A tool run attributed to ATT&CK technique(s) is a technique observation
	// per technique, so a tool-exercised technique is charted and adjudicable.
	started := time.Now().UTC()
	for _, tech := range toolmap.Techniques(in.ToolName) {
		if _, err := upsertObservation(ctx, tx, ObserveInput{
			EngagementID:     in.EngagementID,
			Kind:             ObservationKindToolRun,
			RefID:            id,
			ATTCKTechniqueID: tech,
			Asset:            in.Asset,
			Marker:           in.ExecutionID,
			StartedAt:        started,
		}); err != nil {
			return 0, fmt.Errorf("insert tool run: observation: %w", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return 0, fmt.Errorf("insert tool run: commit: %w", err)
	}
	return id, nil
}

const toolRunColumns = `
	id, engagement_id, tool_name, args, COALESCE(stdout_path, ''), COALESCE(stderr_path, ''),
	exit_code, COALESCE(duration_ms, 0), finding_ids, created_at, COALESCE(execution_id, '')`

func scanToolRun(row pgx.Row) (ToolRun, error) {
	var r ToolRun
	var argsRaw []byte
	if err := row.Scan(
		&r.ID, &r.EngagementID, &r.ToolName, &argsRaw, &r.StdoutAddress, &r.StderrAddress,
		&r.ExitCode, &r.DurationMS, &r.FindingIDs, &r.CreatedAt, &r.ExecutionID,
	); err != nil {
		return ToolRun{}, err
	}
	if len(argsRaw) > 0 {
		_ = json.Unmarshal(argsRaw, &r.Args)
	}
	if r.FindingIDs == nil {
		r.FindingIDs = []int64{}
	}
	return r, nil
}

func (t *ToolRuns) Get(ctx context.Context, id int64) (ToolRun, error) {
	if t == nil {
		return ToolRun{}, errors.New("tool runs store: postgres not configured")
	}
	r, err := scanToolRun(t.pool.QueryRow(ctx,
		`SELECT `+toolRunColumns+` FROM harness.tool_runs WHERE id = $1`, id))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ToolRun{}, fmt.Errorf("tool run %d %w", id, ErrNotFound)
		}
		return ToolRun{}, fmt.Errorf("get tool run %d: %w", id, err)
	}
	return r, nil
}

// GetByExecutionID returns the run recorded for an MCP execution.
func (t *ToolRuns) GetByExecutionID(ctx context.Context, executionID string) (ToolRun, error) {
	if t == nil {
		return ToolRun{}, errors.New("tool runs store: postgres not configured")
	}
	r, err := scanToolRun(t.pool.QueryRow(ctx,
		`SELECT `+toolRunColumns+` FROM harness.tool_runs WHERE execution_id = $1`, executionID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ToolRun{}, fmt.Errorf("tool run for execution %s %w", executionID, ErrNotFound)
		}
		return ToolRun{}, fmt.Errorf("get tool run for execution %s: %w", executionID, err)
	}
	return r, nil
}

func (t *ToolRuns) ListForEngagement(ctx context.Context, engagementID int64, limit int) ([]ToolRun, error) {
	if t == nil {
		return nil, errors.New("tool runs store: postgres not configured")
	}
	q := `SELECT ` + toolRunColumns + ` FROM harness.tool_runs WHERE engagement_id = $1 ORDER BY created_at DESC, id DESC`
	args := []any{engagementID}
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}

	return collect(ctx, t.pool, "list tool runs", scanToolRun, q, args...)
}

func (t *ToolRuns) ReferencedEvidence(ctx context.Context) (map[string]struct{}, error) {
	if t == nil {
		return map[string]struct{}{}, nil
	}
	const q = `
		SELECT stdout_path FROM harness.tool_runs WHERE stdout_path IS NOT NULL
		UNION
		SELECT stderr_path FROM harness.tool_runs WHERE stderr_path IS NOT NULL
	`
	rows, err := t.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("referenced evidence: %w", err)
	}
	defer rows.Close()

	out := map[string]struct{}{}
	for rows.Next() {
		var addr string
		if err := rows.Scan(&addr); err != nil {
			return nil, fmt.Errorf("scan referenced evidence: %w", err)
		}

		out[strings.TrimPrefix(strings.TrimSpace(addr), "sha256:")] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("referenced evidence rows: %w", err)
	}
	return out, nil
}

type LinkableRunsInput struct {
	EngagementID int64

	Since time.Time

	Limit int

	ExcludeTools []string
}

func (t *ToolRuns) LinkableRuns(ctx context.Context, in LinkableRunsInput) ([]int64, error) {
	if t == nil {
		return nil, errors.New("tool runs store: postgres not configured")
	}
	if in.EngagementID == 0 {
		return nil, errors.New("engagement_id is required")
	}

	q := `SELECT id FROM harness.tool_runs WHERE engagement_id = $1`
	args := []any{in.EngagementID}
	if !in.Since.IsZero() {
		args = append(args, in.Since)
		q += fmt.Sprintf(" AND created_at >= $%d", len(args))
	}
	if len(in.ExcludeTools) > 0 {
		args = append(args, in.ExcludeTools)
		q += fmt.Sprintf(" AND NOT (tool_name = ANY($%d))", len(args))
	}
	q += " ORDER BY created_at DESC, id DESC"
	if in.Limit > 0 {
		args = append(args, in.Limit)
		q += fmt.Sprintf(" LIMIT $%d", len(args))
	}

	return collect(ctx, t.pool, "linkable runs", func(r pgx.Row) (id int64, err error) {
		err = r.Scan(&id)
		return id, err
	}, q, args...)
}

func (t *ToolRuns) LinkFindingToRuns(ctx context.Context, findingID int64, runIDs []int64) (int, error) {
	if t == nil {
		return 0, errors.New("tool runs store: postgres not configured")
	}
	if findingID == 0 || len(runIDs) == 0 {
		return 0, nil
	}
	const q = `
		UPDATE harness.tool_runs
		SET finding_ids = array_append(finding_ids, $1)
		WHERE id = ANY($2) AND NOT ($1 = ANY(finding_ids))
	`
	tag, err := t.pool.Exec(ctx, q, findingID, runIDs)
	if err != nil {
		return 0, fmt.Errorf("link finding %d to runs: %w", findingID, err)
	}
	return int(tag.RowsAffected()), nil
}

func (t *ToolRuns) ListForFinding(ctx context.Context, findingID int64) ([]ToolRun, error) {
	if t == nil {
		return nil, errors.New("tool runs store: postgres not configured")
	}
	q := `SELECT ` + toolRunColumns + ` FROM harness.tool_runs
		WHERE $1 = ANY(finding_ids) ORDER BY created_at DESC, id DESC`

	return collect(ctx, t.pool, "list runs for finding", scanToolRun, q, findingID)
}
