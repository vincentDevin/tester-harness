package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/toolapi"

	"github.com/jackc/pgx/v5"
	"go.uber.org/zap"
)

type ToolExecutions struct {
	pool *Pool

	argRedactor    func(tool string, args map[string]any) map[string]any
	resultRedactor func(string) string
}

func NewToolExecutions(pool *Pool) *ToolExecutions {
	if pool == nil {
		return nil
	}
	return &ToolExecutions{pool: pool}
}

func (s *ToolExecutions) SetArgRedactor(fn func(tool string, args map[string]any) map[string]any) {
	s.argRedactor = fn
}

func (s *ToolExecutions) SetResultRedactor(fn func(string) string) { s.resultRedactor = fn }

func (s *ToolExecutions) SaveToolExecution(ctx context.Context, exec *toolapi.ToolExecution) error {

	args := exec.Arguments
	if s.argRedactor != nil {
		args = s.argRedactor(exec.ToolName, exec.Arguments)
	}
	argsJSON, err := json.Marshal(args)
	if err != nil {
		s.pool.logger.Warn("Failed to serialize execution arguments", zap.Error(err))
		argsJSON = []byte("{}")
	}

	var resultText sql.NullString
	if exec.Result != nil {
		resultBytes, err := json.Marshal(exec.Result)
		if err != nil {
			s.pool.logger.Warn("Failed to serialize execution result", zap.Error(err))
		} else {
			str := string(resultBytes)
			if s.resultRedactor != nil {
				str = s.resultRedactor(str)
			}
			resultText = sql.NullString{String: str, Valid: true}
		}
	}

	var errorText sql.NullString
	if exec.Error != "" {
		e := exec.Error
		if s.resultRedactor != nil {
			e = s.resultRedactor(e)
		}
		errorText = sql.NullString{String: e, Valid: true}
	}

	var endTime sql.NullTime
	if exec.EndTime != nil {
		endTime = sql.NullTime{Time: *exec.EndTime, Valid: true}
	}

	var durationMs sql.NullInt64
	if exec.Duration > 0 {
		durationMs = sql.NullInt64{Int64: exec.Duration.Milliseconds(), Valid: true}
	}

	const q = `
		INSERT INTO harness.tool_executions
			(id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms, created_at,
			 conn_id, api_key_id, engagement_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now(), NULLIF($10, ''), NULLIF($11, ''), NULLIF($12, 0))
		ON CONFLICT (id) DO UPDATE SET
			conn_id       = COALESCE(harness.tool_executions.conn_id, EXCLUDED.conn_id),
			api_key_id    = COALESCE(harness.tool_executions.api_key_id, EXCLUDED.api_key_id),
			engagement_id = COALESCE(harness.tool_executions.engagement_id, EXCLUDED.engagement_id),
			tool_name   = EXCLUDED.tool_name,
			arguments   = EXCLUDED.arguments,
			status      = EXCLUDED.status,
			result      = EXCLUDED.result,
			error       = EXCLUDED.error,
			start_time  = EXCLUDED.start_time,
			end_time    = EXCLUDED.end_time,
			duration_ms = EXCLUDED.duration_ms
	`
	if _, err := s.pool.Exec(ctx, q,
		exec.ID, exec.ToolName, argsJSON, exec.Status,
		resultText, errorText, exec.StartTime, endTime, durationMs,
		exec.ConnID, exec.APIKeyID, exec.EngagementID,
	); err != nil {
		s.pool.logger.Error("Failed to save tool execution record", zap.Error(err), zap.String("executionId", exec.ID))
		return err
	}
	return nil
}

func (s *ToolExecutions) CountToolExecutions(ctx context.Context, status, toolName string) (int, error) {
	q, args := buildToolExecQuery("SELECT COUNT(*) FROM harness.tool_executions", status, toolName)
	var count int
	if err := s.pool.QueryRow(ctx, q, args...).Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

func (s *ToolExecutions) LoadToolExecutions(ctx context.Context) ([]*toolapi.ToolExecution, error) {
	return s.LoadToolExecutionsWithPagination(ctx, 0, 1000, "", "")
}

func (s *ToolExecutions) LoadToolExecutionsWithPagination(ctx context.Context, offset, limit int, status, toolName string) ([]*toolapi.ToolExecution, error) {
	if limit <= 0 {
		limit = 1000
	}
	if limit > 10000 {
		limit = 10000
	}

	q, args := buildToolExecQuery(`
		SELECT id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms
		FROM harness.tool_executions
	`, status, toolName)
	args = append(args, limit, offset)
	q += fmt.Sprintf(" ORDER BY start_time DESC LIMIT $%d OFFSET $%d", len(args)-1, len(args))

	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var executions []*toolapi.ToolExecution
	for rows.Next() {
		exec, err := scanToolExecution(rows)
		if err != nil {
			s.pool.logger.Warn("Failed to load execution record", zap.Error(err))
			continue
		}
		executions = append(executions, exec)
	}
	return executions, rows.Err()
}

func (s *ToolExecutions) GetToolExecution(ctx context.Context, id string) (*toolapi.ToolExecution, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms
		FROM harness.tool_executions
		WHERE id = $1
	`, id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return nil, err
		}
		return nil, pgx.ErrNoRows
	}
	exec, err := scanToolExecution(rows)
	if err != nil {
		return nil, err
	}
	return exec, nil
}

func (s *ToolExecutions) DeleteToolExecution(ctx context.Context, id string) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM harness.tool_executions WHERE id = $1`, id); err != nil {
		s.pool.logger.Error("Failed to delete tool execution record", zap.Error(err), zap.String("executionId", id))
		return err
	}
	return nil
}

func (s *ToolExecutions) DeleteToolExecutions(ctx context.Context, ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM harness.tool_executions WHERE id = ANY($1)`, ids); err != nil {
		s.pool.logger.Error("Failed to batch delete tool execution records", zap.Error(err), zap.Int("count", len(ids)))
		return err
	}
	return nil
}

func (s *ToolExecutions) GetToolExecutionsByIDs(ctx context.Context, ids []string) ([]*toolapi.ToolExecution, error) {
	if len(ids) == 0 {
		return []*toolapi.ToolExecution{}, nil
	}
	rows, err := s.pool.Query(ctx, `
		SELECT id, tool_name, arguments, status, result, error, start_time, end_time, duration_ms
		FROM harness.tool_executions
		WHERE id = ANY($1)
	`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var executions []*toolapi.ToolExecution
	for rows.Next() {
		exec, err := scanToolExecution(rows)
		if err != nil {
			s.pool.logger.Warn("Failed to load execution record", zap.Error(err))
			continue
		}
		executions = append(executions, exec)
	}
	return executions, rows.Err()
}

func (s *ToolExecutions) SaveToolStats(ctx context.Context, toolName string, stats *toolapi.ToolStats) error {
	var lastCallTime sql.NullTime
	if stats.LastCallTime != nil {
		lastCallTime = sql.NullTime{Time: *stats.LastCallTime, Valid: true}
	}

	const q = `
		INSERT INTO harness.tool_stats
			(tool_name, total_calls, success_calls, failed_calls, last_call_time, updated_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (tool_name) DO UPDATE SET
			total_calls    = EXCLUDED.total_calls,
			success_calls  = EXCLUDED.success_calls,
			failed_calls   = EXCLUDED.failed_calls,
			last_call_time = EXCLUDED.last_call_time,
			updated_at     = EXCLUDED.updated_at
	`
	if _, err := s.pool.Exec(ctx, q, toolName, stats.TotalCalls, stats.SuccessCalls, stats.FailedCalls, lastCallTime); err != nil {
		s.pool.logger.Error("Failed to save tool statistics", zap.Error(err), zap.String("toolName", toolName))
		return err
	}
	return nil
}

func (s *ToolExecutions) LoadToolStats(ctx context.Context) (map[string]*toolapi.ToolStats, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT tool_name, total_calls, success_calls, failed_calls, last_call_time
		FROM harness.tool_stats
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	stats := make(map[string]*toolapi.ToolStats)
	for rows.Next() {
		var stat toolapi.ToolStats
		var lastCallTime sql.NullTime
		if err := rows.Scan(&stat.ToolName, &stat.TotalCalls, &stat.SuccessCalls, &stat.FailedCalls, &lastCallTime); err != nil {
			s.pool.logger.Warn("Failed to load statistics", zap.Error(err))
			continue
		}
		if lastCallTime.Valid {
			stat.LastCallTime = &lastCallTime.Time
		}
		stats[stat.ToolName] = &stat
	}
	return stats, rows.Err()
}

func (s *ToolExecutions) UpdateToolStats(ctx context.Context, toolName string, totalCalls, successCalls, failedCalls int, lastCallTime *time.Time) error {
	const q = `
		INSERT INTO harness.tool_stats
			(tool_name, total_calls, success_calls, failed_calls, last_call_time, updated_at)
		VALUES ($1, $2, $3, $4, $5, now())
		ON CONFLICT (tool_name) DO UPDATE SET
			total_calls    = harness.tool_stats.total_calls   + EXCLUDED.total_calls,
			success_calls  = harness.tool_stats.success_calls + EXCLUDED.success_calls,
			failed_calls   = harness.tool_stats.failed_calls  + EXCLUDED.failed_calls,
			last_call_time = COALESCE(EXCLUDED.last_call_time, harness.tool_stats.last_call_time),
			updated_at     = now()
	`
	if _, err := s.pool.Exec(ctx, q, toolName, totalCalls, successCalls, failedCalls, lastCallTime); err != nil {
		s.pool.logger.Error("Failed to update tool statistics", zap.Error(err), zap.String("toolName", toolName))
		return err
	}
	return nil
}

func (s *ToolExecutions) DecreaseToolStats(ctx context.Context, toolName string, totalCalls, successCalls, failedCalls int) error {

	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.pool.logger.Error("Failed to begin transaction for tool statistics", zap.Error(err), zap.String("toolName", toolName))
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `
		UPDATE harness.tool_stats
		SET total_calls   = GREATEST(total_calls - $1, 0),
		    success_calls = GREATEST(success_calls - $2, 0),
		    failed_calls  = GREATEST(failed_calls - $3, 0),
		    updated_at    = now()
		WHERE tool_name = $4
	`, totalCalls, successCalls, failedCalls, toolName); err != nil {
		s.pool.logger.Error("Failed to decrease tool statistics", zap.Error(err), zap.String("toolName", toolName))
		return err
	}

	var newTotalCalls int64
	err = tx.QueryRow(ctx, `SELECT total_calls FROM harness.tool_stats WHERE tool_name = $1`, toolName).Scan(&newTotalCalls)
	if errors.Is(err, pgx.ErrNoRows) {

		return tx.Commit(ctx)
	}
	if err != nil {
		s.pool.logger.Error("Failed to read tool statistics after decrease", zap.Error(err), zap.String("toolName", toolName))
		return err
	}
	if newTotalCalls == 0 {
		if _, err := tx.Exec(ctx, `DELETE FROM harness.tool_stats WHERE tool_name = $1`, toolName); err != nil {
			s.pool.logger.Warn("Failed to delete zero statistics record", zap.Error(err), zap.String("toolName", toolName))
			return err
		}
		s.pool.logger.Info("Deleted zero statistics record", zap.String("toolName", toolName))
	}
	return tx.Commit(ctx)
}

func buildToolExecQuery(base, status, toolName string) (string, []any) {
	var (
		conds []string
		args  []any
	)
	if status != "" {
		args = append(args, status)
		conds = append(conds, fmt.Sprintf("status = $%d", len(args)))
	}
	if toolName != "" {
		args = append(args, "%"+toolName+"%")
		conds = append(conds, fmt.Sprintf("tool_name ILIKE $%d", len(args)))
	}
	if len(conds) == 0 {
		return base, args
	}
	return base + " WHERE " + strings.Join(conds, " AND "), args
}

func scanToolExecution(rows pgx.Rows) (*toolapi.ToolExecution, error) {
	var exec toolapi.ToolExecution
	var argsJSON []byte
	var resultText sql.NullString
	var errorText sql.NullString
	var endTime sql.NullTime
	var durationMs sql.NullInt64

	if err := rows.Scan(
		&exec.ID, &exec.ToolName, &argsJSON, &exec.Status,
		&resultText, &errorText, &exec.StartTime, &endTime, &durationMs,
	); err != nil {
		return nil, err
	}

	exec.Arguments = make(map[string]any)
	if len(argsJSON) > 0 {
		if err := json.Unmarshal(argsJSON, &exec.Arguments); err != nil {
			exec.Arguments = make(map[string]any)
		}
	}
	if resultText.Valid && resultText.String != "" {
		var result toolapi.ToolResult
		if err := json.Unmarshal([]byte(resultText.String), &result); err == nil {
			exec.Result = &result
		}
	}
	if errorText.Valid {
		exec.Error = errorText.String
	}
	if endTime.Valid {
		exec.EndTime = &endTime.Time
	}
	if durationMs.Valid {
		exec.Duration = time.Duration(durationMs.Int64) * time.Millisecond
	}
	return &exec, nil
}
