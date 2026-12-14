package postgres

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type MCPSessions struct {
	pool *Pool
}

func NewMCPSessions(pool *Pool) *MCPSessions {
	if pool == nil {
		return nil
	}
	return &MCPSessions{pool: pool}
}

type MCPSessionInsert struct {
	ID            string
	SessionID     string
	Transport     string
	RemoteAddr    string
	ClientName    string
	ClientVersion string
	// APIKeyID is the client key that opened the session; empty for the
	// shared admin token or a local stdio session.
	APIKeyID string
}

type MCPSessionRow struct {
	ID             string     `json:"id"`
	SessionID      string     `json:"session_id,omitempty"`
	Transport      string     `json:"transport"`
	RemoteAddr     string     `json:"remote_addr,omitempty"`
	ClientName     string     `json:"client_name,omitempty"`
	ClientVersion  string     `json:"client_version,omitempty"`
	APIKeyID       string     `json:"api_key_id,omitempty"`
	EngagementID   int64      `json:"engagement_id,omitempty"`
	TargetID       string     `json:"target_id,omitempty"`
	ToolCalls      int64      `json:"tool_calls"`
	ConnectedAt    time.Time  `json:"connected_at"`
	LastActivityAt time.Time  `json:"last_activity_at"`
	DisconnectedAt *time.Time `json:"disconnected_at,omitempty"`
}

func (s *MCPSessions) Insert(ctx context.Context, in MCPSessionInsert) error {
	if s == nil {
		return nil
	}
	const q = `
		INSERT INTO harness.mcp_sessions
			(id, session_id, transport, remote_addr, client_name, client_version, api_key_id)
		VALUES ($1, NULLIF($2, ''), $3, NULLIF($4, ''), NULLIF($5, ''), NULLIF($6, ''), NULLIF($7, ''))
		ON CONFLICT (id) DO UPDATE SET
			api_key_id       = COALESCE(harness.mcp_sessions.api_key_id, EXCLUDED.api_key_id),
			client_name      = COALESCE(NULLIF(EXCLUDED.client_name, ''), harness.mcp_sessions.client_name),
			client_version   = COALESCE(NULLIF(EXCLUDED.client_version, ''), harness.mcp_sessions.client_version),
			last_activity_at = now()
	`
	if _, err := s.pool.Exec(ctx, q, in.ID, in.SessionID, in.Transport, in.RemoteAddr, in.ClientName, in.ClientVersion, in.APIKeyID); err != nil {
		return fmt.Errorf("insert mcp session: %w", err)
	}
	return nil
}

func (s *MCPSessions) UpdateBinding(ctx context.Context, id string, engagementID int64, targetID string) error {
	if s == nil {
		return nil
	}
	var engArg *int64
	if engagementID != 0 {
		engArg = &engagementID
	}
	var tgtArg *uuid.UUID
	if targetID != "" {
		if u, err := uuid.Parse(targetID); err == nil {
			tgtArg = &u
		}
	}
	const q = `
		UPDATE harness.mcp_sessions
		SET engagement_id = $2, target_id = $3, last_activity_at = now()
		WHERE id = $1
	`
	if _, err := s.pool.Exec(ctx, q, id, engArg, tgtArg); err != nil {
		return fmt.Errorf("update mcp session binding: %w", err)
	}
	return nil
}

func (s *MCPSessions) Disconnect(ctx context.Context, id string, toolCalls int64) error {
	if s == nil {
		return nil
	}
	const q = `
		UPDATE harness.mcp_sessions
		SET disconnected_at = now(), tool_calls = $2, last_activity_at = now()
		WHERE id = $1 AND disconnected_at IS NULL
	`
	if _, err := s.pool.Exec(ctx, q, id, toolCalls); err != nil {
		return fmt.Errorf("disconnect mcp session: %w", err)
	}
	return nil
}

func (s *MCPSessions) List(ctx context.Context, liveOnly bool, limit, offset int) ([]MCPSessionRow, error) {
	if s == nil {
		return nil, fmt.Errorf("mcp sessions store: postgres not configured")
	}
	if limit <= 0 {
		limit = 200
	}
	if limit > 1000 {
		limit = 1000
	}
	where := ""
	if liveOnly {
		where = " WHERE disconnected_at IS NULL"
	}
	q := `
		SELECT id, COALESCE(session_id, ''), transport, COALESCE(remote_addr, ''),
		       COALESCE(client_name, ''), COALESCE(client_version, ''), COALESCE(api_key_id, ''),
		       engagement_id, target_id, tool_calls, connected_at, last_activity_at, disconnected_at
		FROM harness.mcp_sessions` + where +
		` ORDER BY connected_at DESC LIMIT $1 OFFSET $2`

	return collect(ctx, s.pool, "list mcp sessions", func(row pgx.Row) (r MCPSessionRow, err error) {
		var (
			engID  *int64
			tgtID  *uuid.UUID
			discAt *time.Time
		)
		if err = row.Scan(
			&r.ID, &r.SessionID, &r.Transport, &r.RemoteAddr,
			&r.ClientName, &r.ClientVersion, &r.APIKeyID,
			&engID, &tgtID, &r.ToolCalls, &r.ConnectedAt, &r.LastActivityAt, &discAt,
		); err != nil {
			return r, err
		}
		if engID != nil {
			r.EngagementID = *engID
		}
		if tgtID != nil {
			r.TargetID = tgtID.String()
		}
		r.DisconnectedAt = discAt
		return r, nil
	}, q, limit, offset)
}
