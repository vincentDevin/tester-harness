package detevents

import (
	"context"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

func TestSelfDetectability(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	packs := pgdb.NewDetectionPacks(pool)
	row := pgdb.HTTPExchange{Method: "GET", Host: "app.example.com", Path: "/", Status: status(200), EvidenceSHA256: "sha-1"}
	rep, err := collectorWith(row, []byte(exchangeDocJSON)).SelfDetectability(ctx, packs, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.FootprintHits) == 0 {
		t.Errorf("a sqlmap user agent in the evidence is a footprint hit: %+v", rep)
	}
	if _, err := NewCollector(erroringExchanges{}, fakeStore{}, Sources{}).SelfDetectability(ctx, packs, 1); err == nil {
		t.Error("an evidence error should surface")
	}
	pool.Close()
	if _, err := collectorWith(row, nil).SelfDetectability(ctx, packs, 1); err == nil {
		t.Error("a rules error should surface")
	}
}
