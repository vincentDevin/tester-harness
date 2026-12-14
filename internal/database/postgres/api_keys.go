package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"tester-harness/internal/events"
)

type APIKeys struct {
	pool *Pool
}

func NewAPIKeys(pool *Pool) *APIKeys {
	if pool == nil {
		return nil
	}
	return &APIKeys{pool: pool}
}

type APIKeyInsert struct {
	ID        string
	Name      string
	KeyPrefix string
	KeyHash   string
	Role      string
	ExpiresAt *time.Time
}

type APIKeyRow struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	KeyPrefix  string     `json:"key_prefix"`
	Role       string     `json:"role,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	// AgentModel and PromptVersion are what the operator declares drives the
	// key; the server cannot observe either.
	AgentModel    string `json:"agent_model,omitempty"`
	PromptVersion string `json:"prompt_version,omitempty"`

	// Audited are the events written with a change to the key, for the bus.
	Audited []events.ActivityEvent `json:"-"`
}

type APIKeyValidation struct {
	ID         string
	Name       string
	Role       string
	LastUsedAt *time.Time
	ExpiresAt  *time.Time
	RevokedAt  *time.Time
}

func (s *APIKeys) Insert(ctx context.Context, in APIKeyInsert) error {
	if s == nil {
		return fmt.Errorf("api keys store: postgres not configured")
	}
	const q = `
		INSERT INTO harness.api_keys
			(id, name, key_prefix, key_hash, role, expires_at)
		VALUES ($1, $2, $3, $4, NULLIF($5, ''), $6)
	`
	if _, err := s.pool.Exec(ctx, q, in.ID, in.Name, in.KeyPrefix, in.KeyHash, in.Role, in.ExpiresAt); err != nil {
		return fmt.Errorf("insert api key: %w", err)
	}
	return nil
}

func (s *APIKeys) GetByHash(ctx context.Context, keyHash string) (*APIKeyValidation, error) {
	if s == nil {
		return nil, nil
	}
	const q = `
		SELECT id, name, COALESCE(role, ''), last_used_at, expires_at, revoked_at
		FROM harness.api_keys
		WHERE key_hash = $1
	`
	var v APIKeyValidation
	err := s.pool.QueryRow(ctx, q, keyHash).Scan(&v.ID, &v.Name, &v.Role, &v.LastUsedAt, &v.ExpiresAt, &v.RevokedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("get api key by hash: %w", err)
	}
	return &v, nil
}

func (s *APIKeys) List(ctx context.Context) ([]APIKeyRow, error) {
	if s == nil {
		return nil, fmt.Errorf("api keys store: postgres not configured")
	}
	q := `
		SELECT ` + apiKeyColumns + `
		FROM harness.api_keys
		ORDER BY created_at DESC
	`
	return collect(ctx, s.pool, "list api keys", scanAPIKey, q)
}

func (s *APIKeys) Revoke(ctx context.Context, id string) (bool, error) {
	if s == nil {
		return false, fmt.Errorf("api keys store: postgres not configured")
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE harness.api_keys SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`, id)
	if err != nil {
		return false, fmt.Errorf("revoke api key: %w", err)
	}
	return tag.RowsAffected() > 0, nil
}

func (s *APIKeys) TouchLastUsed(ctx context.Context, id string) error {
	if s == nil {
		return nil
	}
	if _, err := s.pool.Exec(ctx, `UPDATE harness.api_keys SET last_used_at = now() WHERE id = $1`, id); err != nil {
		return fmt.Errorf("touch api key: %w", err)
	}
	return nil
}

//nolint:gosec // G101: a column list, not a credential
const apiKeyColumns = `id, name, key_prefix, COALESCE(role, ''), created_at, last_used_at, expires_at, revoked_at,
	COALESCE(agent_model, ''), COALESCE(prompt_version, '')`

func scanAPIKey(row pgx.Row) (APIKeyRow, error) {
	var r APIKeyRow
	err := row.Scan(&r.ID, &r.Name, &r.KeyPrefix, &r.Role, &r.CreatedAt, &r.LastUsedAt, &r.ExpiresAt, &r.RevokedAt,
		&r.AgentModel, &r.PromptVersion)
	return r, err
}

// APIKeyDeclaration is what the operator declares drives a client key.
type APIKeyDeclaration struct {
	AgentModel, PromptVersion string
	// Audit builds the events that record the declaration, written in the
	// same transaction.
	Audit func(APIKeyRow) []events.ActivityEvent
}

// Declare records the model and prompt version the operator says drive an
// active key. An empty value clears it.
func (s *APIKeys) Declare(ctx context.Context, id string, d APIKeyDeclaration) (APIKeyRow, error) {
	if s == nil {
		return APIKeyRow{}, fmt.Errorf("api keys store: postgres not configured")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return APIKeyRow{}, fmt.Errorf("begin key declaration: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	r, err := scanAPIKey(tx.QueryRow(ctx, `UPDATE harness.api_keys
		SET agent_model = NULLIF($2, ''), prompt_version = NULLIF($3, '')
		WHERE id = $1 AND revoked_at IS NULL RETURNING `+apiKeyColumns,
		id, strings.TrimSpace(d.AgentModel), strings.TrimSpace(d.PromptVersion)))
	if errors.Is(err, pgx.ErrNoRows) {
		return APIKeyRow{}, fmt.Errorf("active api key %s %w", id, ErrNotFound)
	}
	if err != nil {
		return APIKeyRow{}, fmt.Errorf("declare api key %s: %w", id, err)
	}
	if d.Audit != nil {
		if r.Audited, err = recordAudit(ctx, tx, d.Audit(r)); err != nil {
			return APIKeyRow{}, err
		}
	}
	return r, tx.Commit(ctx)
}
