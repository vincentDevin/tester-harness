package execgate

import (
	"context"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/database/postgres"

	"go.uber.org/zap"
)

// fakeKeyStore is an in-memory apiKeyStore for white-box manager tests (no DB).
type fakeKeyStore struct {
	byHash   map[string]*postgres.APIKeyValidation
	hashByID map[string]string
}

func newFakeKeyStore() *fakeKeyStore {
	return &fakeKeyStore{
		byHash:   map[string]*postgres.APIKeyValidation{},
		hashByID: map[string]string{},
	}
}

func (f *fakeKeyStore) Insert(_ context.Context, in postgres.APIKeyInsert) error {
	f.byHash[in.KeyHash] = &postgres.APIKeyValidation{
		ID: in.ID, Name: in.Name, Role: in.Role, ExpiresAt: in.ExpiresAt,
	}
	f.hashByID[in.ID] = in.KeyHash
	return nil
}

func (f *fakeKeyStore) GetByHash(_ context.Context, keyHash string) (*postgres.APIKeyValidation, error) {
	v, ok := f.byHash[keyHash]
	if !ok {
		return nil, nil
	}
	cp := *v
	return &cp, nil
}

func (f *fakeKeyStore) List(_ context.Context) ([]postgres.APIKeyRow, error) { return nil, nil }

func (f *fakeKeyStore) Revoke(_ context.Context, id string) (bool, error) {
	h, ok := f.hashByID[id]
	if !ok || f.byHash[h].RevokedAt != nil {
		return false, nil
	}
	now := time.Now()
	f.byHash[h].RevokedAt = &now
	return true, nil
}

func (f *fakeKeyStore) TouchLastUsed(_ context.Context, _ string) error { return nil }

func newTestManager(store apiKeyStore, now func() time.Time) *APIKeyManager {
	return &APIKeyManager{store: store, logger: zap.NewNop(), now: now}
}

func TestAPIKeyGenerateValidate(t *testing.T) {
	store := newFakeKeyStore()
	m := newTestManager(store, time.Now)

	plaintext, row, err := m.Generate(context.Background(), "ci-bot", "Information Gathering", 0)
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if !strings.HasPrefix(plaintext, APIKeyPrefix) {
		t.Errorf("plaintext missing prefix: %q", plaintext)
	}
	if row.KeyPrefix == plaintext {
		t.Errorf("stored prefix must be a fragment, not the full key")
	}

	id, ok := m.Validate(context.Background(), plaintext)
	if !ok {
		t.Fatal("valid key rejected")
	}
	if id.Name != "ci-bot" || id.Role != "Information Gathering" {
		t.Errorf("identity mismatch: %+v", id)
	}

	// Wrong prefix + unknown key are rejected.
	if _, ok := m.Validate(context.Background(), "bearer-not-a-key"); ok {
		t.Error("non-prefixed token accepted")
	}
	if _, ok := m.Validate(context.Background(), APIKeyPrefix+"deadbeefdeadbeef"); ok {
		t.Error("unknown key accepted")
	}
}

func TestAPIKeyRevoke(t *testing.T) {
	store := newFakeKeyStore()
	m := newTestManager(store, time.Now)
	plaintext, row, err := m.Generate(context.Background(), "k", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Validate(context.Background(), plaintext); !ok {
		t.Fatal("key should be valid before revoke")
	}
	revoked, err := m.Revoke(context.Background(), row.ID)
	if err != nil || !revoked {
		t.Fatalf("Revoke: revoked=%v err=%v", revoked, err)
	}
	if _, ok := m.Validate(context.Background(), plaintext); ok {
		t.Error("revoked key still validates")
	}
	// Double-revoke is a no-op.
	if again, _ := m.Revoke(context.Background(), row.ID); again {
		t.Error("double revoke returned true")
	}
}

func TestAPIKeyExpiry(t *testing.T) {
	store := newFakeKeyStore()
	clock := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	now := func() time.Time { return clock }
	m := newTestManager(store, now)

	plaintext, _, err := m.Generate(context.Background(), "short", "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Validate(context.Background(), plaintext); !ok {
		t.Fatal("key should be valid before expiry")
	}
	// Advance the clock past expiry.
	clock = clock.Add(2 * time.Hour)
	if _, ok := m.Validate(context.Background(), plaintext); ok {
		t.Error("expired key still validates")
	}
}

func TestAPIKeyManagerDisabledWithoutStore(t *testing.T) {
	m := NewAPIKeyManager(nil, nil)
	if m.Enabled() {
		t.Error("manager with nil store should be disabled")
	}
	if _, ok := m.Validate(context.Background(), APIKeyPrefix+"x"); ok {
		t.Error("disabled manager validated a key")
	}
	if _, _, err := m.Generate(context.Background(), "n", "", 0); err == nil {
		t.Error("disabled manager generated a key")
	}
}
