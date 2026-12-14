package execgate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"tester-harness/internal/database/postgres"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// APIKeyPrefix is the literal prefix every minted key carries. The inbound-MCP
// auth adapter uses it to route a presented credential to API-key validation
// vs. shared-token validation.
const APIKeyPrefix = "th_"

// touchInterval throttles last_used_at writes so the validation hot path (every
// inbound MCP call) doesn't write to Postgres on every request.
const touchInterval = time.Minute

// apiKeyStore is the persistence the manager needs; *postgres.APIKeys satisfies
// it. Declared here (over postgres types, which the security package already
// imports) so the manager is unit-testable with an in-memory fake — no DB.
type apiKeyStore interface {
	Insert(ctx context.Context, in postgres.APIKeyInsert) error
	GetByHash(ctx context.Context, keyHash string) (*postgres.APIKeyValidation, error)
	List(ctx context.Context) ([]postgres.APIKeyRow, error)
	Revoke(ctx context.Context, id string) (bool, error)
	TouchLastUsed(ctx context.Context, id string) error
}

// APIKeyManager mints and validates long-lived per-client MCP API keys. The full
// key is returned ONCE at Generate and never stored — only its sha256 hash.
// Validation is a single indexed hash lookup; revoke is effective immediately
// (no validation cache).
type APIKeyManager struct {
	store  apiKeyStore
	logger *zap.Logger
	// now is overridable in tests; defaults to time.Now.
	now func() time.Time
}

// APIKeyIdentity is the authenticated caller behind a valid key.
type APIKeyIdentity struct {
	ID   string
	Name string
	Role string // optional default tool-ACL role; "" = none (full tool set)
}

// NewAPIKeyManager wires the manager to its store. A nil store (no DB) yields a
// manager whose Validate always fails and Generate/List/Revoke return a
// not-configured error — callers fall back to shared-token auth.
func NewAPIKeyManager(store *postgres.APIKeys, logger *zap.Logger) *APIKeyManager {
	if logger == nil {
		logger = zap.NewNop()
	}
	// Hold the concrete store via the interface. A nil *postgres.APIKeys is
	// kept as a nil interface so Enabled() reports false and the manager
	// degrades to shared-token auth.
	var s apiKeyStore
	if store != nil {
		s = store
	}
	return &APIKeyManager{store: s, logger: logger, now: time.Now}
}

// Enabled reports whether key auth is backed by a store.
func (m *APIKeyManager) Enabled() bool { return m != nil && m.store != nil }

// Generate mints a new key, persists its hash, and returns the plaintext ONCE.
// ttl <= 0 means the key never expires (the common case for headless clients).
// role is an optional default tool-ACL role.
func (m *APIKeyManager) Generate(ctx context.Context, name, role string, ttl time.Duration) (plaintext string, row postgres.APIKeyRow, err error) {
	if !m.Enabled() {
		return "", postgres.APIKeyRow{}, fmt.Errorf("api key store not configured")
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", postgres.APIKeyRow{}, fmt.Errorf("api key name is required")
	}

	buf := make([]byte, 32)
	if _, err = rand.Read(buf); err != nil {
		return "", postgres.APIKeyRow{}, fmt.Errorf("generate api key: %w", err)
	}
	plaintext = APIKeyPrefix + base64.RawURLEncoding.EncodeToString(buf)
	id := uuid.NewString()
	prefix := plaintext[:12] // non-secret display fragment
	hash := hashKey(plaintext)

	var expiresAt *time.Time
	if ttl > 0 {
		t := m.now().Add(ttl).UTC()
		expiresAt = &t
	}

	if err = m.store.Insert(ctx, postgres.APIKeyInsert{
		ID: id, Name: name, KeyPrefix: prefix, KeyHash: hash, Role: role, ExpiresAt: expiresAt,
	}); err != nil {
		return "", postgres.APIKeyRow{}, err
	}

	row = postgres.APIKeyRow{
		ID: id, Name: name, KeyPrefix: prefix, Role: role,
		CreatedAt: m.now().UTC(), ExpiresAt: expiresAt,
	}
	return plaintext, row, nil
}

// Validate checks a presented credential. Returns (identity, true) only when
// the key has the right prefix, matches a stored hash, and is neither revoked
// nor expired. last_used_at is stamped best-effort + throttled, off the hot
// path. Any failure (wrong prefix, no match, revoked, expired, DB error)
// returns (nil, false) — the caller 401s without leaking which it was.
func (m *APIKeyManager) Validate(ctx context.Context, presented string) (*APIKeyIdentity, bool) {
	if !m.Enabled() || !strings.HasPrefix(presented, APIKeyPrefix) {
		return nil, false
	}
	rec, err := m.store.GetByHash(ctx, hashKey(presented))
	if err != nil {
		m.logger.Warn("api key lookup failed", zap.Error(err))
		return nil, false
	}
	if rec == nil || rec.RevokedAt != nil {
		return nil, false
	}
	if rec.ExpiresAt != nil && m.now().After(*rec.ExpiresAt) {
		return nil, false
	}
	if rec.LastUsedAt == nil || m.now().Sub(*rec.LastUsedAt) > touchInterval {
		id := rec.ID
		go func() {
			tctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			if e := m.store.TouchLastUsed(tctx, id); e != nil {
				m.logger.Debug("touch api key last_used failed", zap.Error(e))
			}
		}()
	}
	return &APIKeyIdentity{ID: rec.ID, Name: rec.Name, Role: rec.Role}, true
}

// List returns every key (active + revoked), never the secret.
func (m *APIKeyManager) List(ctx context.Context) ([]postgres.APIKeyRow, error) {
	if !m.Enabled() {
		return nil, fmt.Errorf("api key store not configured")
	}
	return m.store.List(ctx)
}

// Revoke disables a key immediately. Returns false when the id is unknown or
// already revoked.
func (m *APIKeyManager) Revoke(ctx context.Context, id string) (bool, error) {
	if !m.Enabled() {
		return false, fmt.Errorf("api key store not configured")
	}
	return m.store.Revoke(ctx, id)
}

func hashKey(full string) string {
	sum := sha256.Sum256([]byte(full))
	return hex.EncodeToString(sum[:])
}
