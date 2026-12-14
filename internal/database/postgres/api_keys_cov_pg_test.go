package postgres

import (
	"context"
	"testing"
	"time"
)

func TestAPIKeysNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewAPIKeys(nil) != nil {
		t.Error("NewAPIKeys(nil) should be nil")
	}
	var s *APIKeys
	if err := s.Insert(ctx, APIKeyInsert{}); err == nil {
		t.Error("Insert nil")
	}
	if v, err := s.GetByHash(ctx, "h"); v != nil || err != nil {
		t.Errorf("GetByHash nil = %v %v", v, err)
	}
	if _, err := s.List(ctx); err == nil {
		t.Error("List nil")
	}
	if _, err := s.Revoke(ctx, "i"); err == nil {
		t.Error("Revoke nil")
	}
	if err := s.TouchLastUsed(ctx, "i"); err != nil {
		t.Errorf("TouchLastUsed nil = %v", err)
	}

	c := NewAPIKeys(covbClosedPool(t))
	if err := c.Insert(ctx, APIKeyInsert{ID: "i"}); err == nil {
		t.Error("Insert closed")
	}
	if _, err := c.GetByHash(ctx, "h"); err == nil {
		t.Error("GetByHash closed")
	}
	if _, err := c.List(ctx); err == nil {
		t.Error("List closed")
	}
	if _, err := c.Revoke(ctx, "i"); err == nil {
		t.Error("Revoke closed")
	}
	if err := c.TouchLastUsed(ctx, "i"); err == nil {
		t.Error("TouchLastUsed closed")
	}
}

func TestAPIKeysLifecycleCov(t *testing.T) {
	t.Parallel()
	s := NewAPIKeys(newTestPool(t))
	ctx := context.Background()
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)

	if err := s.Insert(ctx, APIKeyInsert{ID: "k1", Name: "ci", KeyPrefix: "thk_ab", KeyHash: "hash1", Role: "operator", ExpiresAt: &exp}); err != nil {
		t.Fatalf("Insert: %v", err)
	}
	if err := s.Insert(ctx, APIKeyInsert{ID: "k2", Name: "plain", KeyPrefix: "thk_cd", KeyHash: "hash2"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Insert(ctx, APIKeyInsert{ID: "k3", Name: "dup", KeyPrefix: "p", KeyHash: "hash1"}); err == nil {
		t.Error("duplicate hash should fail")
	}

	v, err := s.GetByHash(ctx, "hash1")
	if err != nil || v == nil || v.ID != "k1" || v.Role != "operator" || v.ExpiresAt == nil || !v.ExpiresAt.Equal(exp) || v.LastUsedAt != nil || v.RevokedAt != nil {
		t.Fatalf("GetByHash = %+v %v", v, err)
	}
	if v, err := s.GetByHash(ctx, "unknown"); v != nil || err != nil {
		t.Errorf("unknown hash = %v %v", v, err)
	}

	if err := s.TouchLastUsed(ctx, "k1"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Revoke(ctx, "k2"); err != nil || !ok {
		t.Fatalf("Revoke = %v %v", ok, err)
	}
	if ok, _ := s.Revoke(ctx, "k2"); ok {
		t.Error("already revoked should report false")
	}

	rows, err := s.List(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("List = %+v %v", rows, err)
	}
	by := map[string]APIKeyRow{}
	for _, r := range rows {
		by[r.ID] = r
	}
	if by["k1"].LastUsedAt == nil || by["k1"].RevokedAt != nil || by["k2"].RevokedAt == nil || by["k2"].Role != "" || by["k1"].KeyPrefix != "thk_ab" {
		t.Errorf("rows = %+v", by)
	}
}
