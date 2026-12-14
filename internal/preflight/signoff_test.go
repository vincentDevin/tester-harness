package preflight

import (
	"context"
	"errors"
	"strings"
	"testing"

	"tester-harness/internal/config"
)

func TestCheckOperatorSignature(t *testing.T) {
	count := func(n int, err error) func(context.Context) (int, error) {
		return func(context.Context) (int, error) { return n, err }
	}
	for _, tc := range []struct {
		name   string
		keys   func(context.Context) (int, error)
		status Status
		detail string
	}{
		{"with keys", count(2, nil), StatusOK, "2 active key"},
		{"without keys", count(0, nil), StatusWarn, "no enabled operator has an active key"},
		{"count failed", count(0, errors.New("relation does not exist")), StatusWarn, "could not be counted"},
	} {
		c := checkOperatorSignature(context.Background(), tc.keys)
		if c.Name != "operator-signature" || c.Status != tc.status || !strings.Contains(c.Detail, tc.detail) {
			t.Errorf("%s: %+v", tc.name, c)
		}
		if c.Status == StatusWarn && c.Remedy == "" {
			t.Errorf("%s: a warning without a remedy", tc.name)
		}
	}
}

func TestCountActiveOperatorKeysNeedsDSN(t *testing.T) {
	t.Setenv("DATABASE_DSN", "")
	cfg := &config.Config{}
	if _, err := countActiveOperatorKeys(cfg)(context.Background()); err == nil {
		t.Error("counted keys with no DSN")
	}
	cfg.Database.DSN = "postgres://u:p@127.0.0.1:1/db?connect_timeout=1"
	if _, err := countActiveOperatorKeys(cfg)(context.Background()); err == nil {
		t.Error("counted keys on an unreachable database")
	}
}
