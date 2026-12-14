package serve

import (
	"context"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/evidence"
	"tester-harness/internal/redact"
	"tester-harness/internal/testkit/pgtest"
)

func TestEvidenceEvents(t *testing.T) {
	t.Parallel()
	if evidenceEvents(nil, nil) != nil {
		t.Error("no Postgres, no collector")
	}
	pool, err := pgdb.New(context.Background(), pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	if evidenceEvents(pool, nil) != nil {
		t.Error("no evidence store, no collector")
	}
	store, err := evidence.New(t.TempDir(), evidence.DefaultMaxBlobBytes, redact.New(nil), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	if evidenceEvents(pool, store) == nil {
		t.Error("Postgres and an evidence store make a collector")
	}
}
