package execgate

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

func TestAPIKeyLifecycleAgainstPostgres(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := postgres.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	m := NewAPIKeyManager(postgres.NewAPIKeys(pool), nil)
	if !m.Enabled() {
		t.Fatal("manager with a store reports disabled")
	}

	key, row, err := m.Generate(ctx, "  ci-runner  ", "reader", 0)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(key, APIKeyPrefix) || row.Name != "ci-runner" || row.Role != "reader" || row.ExpiresAt != nil {
		t.Fatalf("key=%q row=%+v", key, row)
	}
	if row.KeyPrefix != key[:12] {
		t.Fatalf("prefix = %q", row.KeyPrefix)
	}

	id, ok := m.Validate(ctx, key)
	if !ok || id.ID != row.ID || id.Name != "ci-runner" || id.Role != "reader" {
		t.Fatalf("Validate = %+v, %v", id, ok)
	}
	for name, bad := range map[string]string{
		"empty":        "",
		"wrong prefix": "sk_" + strings.TrimPrefix(key, APIKeyPrefix),
		"unknown key":  APIKeyPrefix + "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"truncated":    key[:len(key)-1],
	} {
		if got, ok := m.Validate(ctx, bad); ok || got != nil {
			t.Errorf("%s: Validate = %+v, %v", name, got, ok)
		}
	}

	rows, err := m.List(ctx)
	if err != nil || len(rows) != 1 || rows[0].ID != row.ID {
		t.Fatalf("List = %+v, %v", rows, err)
	}
	if strings.Contains(rows[0].KeyPrefix, key[12:]) {
		t.Fatal("List exposes more than the display prefix")
	}

	if revoked, err := m.Revoke(ctx, row.ID); err != nil || !revoked {
		t.Fatalf("Revoke = %v, %v", revoked, err)
	}
	if revoked, err := m.Revoke(ctx, row.ID); err != nil || revoked {
		t.Fatalf("second Revoke = %v, %v; want false", revoked, err)
	}
	if _, ok := m.Validate(ctx, key); ok {
		t.Fatal("a revoked key still validates")
	}
}

func TestAPIKeyExpiryAgainstPostgres(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	pool, err := postgres.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)

	m := NewAPIKeyManager(postgres.NewAPIKeys(pool), zap.NewNop())
	clock := time.Now()
	m.now = func() time.Time { return clock }

	key, row, err := m.Generate(ctx, "short-lived", "", time.Hour)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if row.ExpiresAt == nil || !row.ExpiresAt.After(clock) {
		t.Fatalf("row.ExpiresAt = %v", row.ExpiresAt)
	}
	if _, ok := m.Validate(ctx, key); !ok {
		t.Fatal("key invalid before expiry")
	}
	clock = clock.Add(2 * time.Hour)
	if _, ok := m.Validate(ctx, key); ok {
		t.Fatal("an expired key still validates")
	}
}

// errKeyStore fails every call, optionally signalling TouchLastUsed.
type errKeyStore struct {
	fakeKeyStore
	insertErr, getErr, listErr, revokeErr, touchErr error
	touched                                         chan string
}

func (s *errKeyStore) Insert(ctx context.Context, in postgres.APIKeyInsert) error {
	if s.insertErr != nil {
		return s.insertErr
	}
	return s.fakeKeyStore.Insert(ctx, in)
}

func (s *errKeyStore) GetByHash(ctx context.Context, h string) (*postgres.APIKeyValidation, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.fakeKeyStore.GetByHash(ctx, h)
}

func (s *errKeyStore) List(context.Context) ([]postgres.APIKeyRow, error) { return nil, s.listErr }

func (s *errKeyStore) Revoke(ctx context.Context, id string) (bool, error) {
	if s.revokeErr != nil {
		return false, s.revokeErr
	}
	return s.fakeKeyStore.Revoke(ctx, id)
}

func (s *errKeyStore) TouchLastUsed(_ context.Context, id string) error {
	s.touched <- id
	return s.touchErr
}

func newErrKeyStore() *errKeyStore {
	return &errKeyStore{fakeKeyStore: *newFakeKeyStore(), touched: make(chan string, 4)}
}

func TestAPIKeyStoreFailuresFailClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	boom := errors.New("store unavailable")
	store := newErrKeyStore()
	core, logs := observer.New(zapcore.DebugLevel)
	m := newTestManager(store, time.Now)
	m.logger = zap.New(core)

	key, _, err := m.Generate(ctx, "k", "", 0)
	if err != nil {
		t.Fatal(err)
	}

	store.getErr = boom
	if id, ok := m.Validate(ctx, key); ok || id != nil {
		t.Fatalf("Validate with the store down = %+v, %v; must fail closed", id, ok)
	}
	if logs.FilterMessage("api key lookup failed").Len() != 1 {
		t.Fatal("lookup failure not logged")
	}

	store.insertErr = boom
	if k, row, err := m.Generate(ctx, "k2", "", 0); !errors.Is(err, boom) || k != "" || row.ID != "" {
		t.Fatalf("Generate = %q %+v %v; a key that was not stored must not be returned", k, row, err)
	}
	store.listErr, store.revokeErr = boom, boom
	if _, err := m.List(ctx); !errors.Is(err, boom) {
		t.Fatalf("List err = %v", err)
	}
	if ok, err := m.Revoke(ctx, "x"); !errors.Is(err, boom) || ok {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}
}

func TestAPIKeyGenerateRejectsBlankName(t *testing.T) {
	t.Parallel()
	m := newTestManager(newErrKeyStore(), time.Now)
	for _, name := range []string{"", "   ", "\t"} {
		if k, _, err := m.Generate(context.Background(), name, "", 0); err == nil || k != "" {
			t.Fatalf("Generate(%q) = %q, %v", name, k, err)
		}
	}
}

func TestAPIKeyDisabledManagerFailsEveryOperation(t *testing.T) {
	t.Parallel()
	var nilMgr *APIKeyManager
	if nilMgr.Enabled() {
		t.Fatal("nil manager enabled")
	}
	m := NewAPIKeyManager(nil, nil)
	if _, err := m.List(context.Background()); err == nil {
		t.Error("List on a disabled manager succeeded")
	}
	if ok, err := m.Revoke(context.Background(), "x"); err == nil || ok {
		t.Error("Revoke on a disabled manager succeeded")
	}
	if _, ok := m.Validate(context.Background(), "no-prefix"); ok {
		t.Error("Validate on a disabled manager succeeded")
	}
}

func TestAPIKeyValidateStampsLastUsedThrottled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newErrKeyStore()
	store.touchErr = errors.New("write failed")
	clock := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	m := newTestManager(store, func() time.Time { return clock })

	key, row, err := m.Generate(ctx, "k", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Validate(ctx, key); !ok {
		t.Fatal("valid key refused; a failing last_used write must not block auth")
	}
	if got := <-store.touched; got != row.ID {
		t.Fatalf("touched %q, want %q", got, row.ID)
	}

	// A recent stamp suppresses the write.
	recent := clock.Add(-10 * time.Second)
	for _, v := range store.byHash {
		v.LastUsedAt = &recent
	}
	if _, ok := m.Validate(ctx, key); !ok {
		t.Fatal("valid key refused")
	}
	// A stale stamp triggers it again.
	stale := clock.Add(-2 * touchInterval)
	for _, v := range store.byHash {
		v.LastUsedAt = &stale
	}
	if _, ok := m.Validate(ctx, key); !ok {
		t.Fatal("valid key refused")
	}
	if got := <-store.touched; got != row.ID {
		t.Fatalf("stale stamp: touched %q", got)
	}
	select {
	case id := <-store.touched:
		t.Fatalf("recent stamp still wrote last_used (%q)", id)
	default:
	}
}
