package report

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/assets"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

func TestReportShowsAssetClasses(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	classes := pgdb.NewAssetClasses(pool)
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "asset-report", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for i, target := range []string{"https://db.example.com/login", "other.test"} {
		if _, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
			Title: "finding", Severity: "HIGH", Fingerprint: "fp-" + target, Evidence: map[string]any{"target": target}}); err != nil {
			t.Fatalf("finding %d: %v", i, err)
		}
	}
	b := NewBuilder(engs, pgdb.NewToolRuns(pool), nil)
	b.SetAssetClasses(classes)
	at := time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC)

	rep, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
	if err != nil || rep.Assets == nil || len(rep.Assets.Classes) != 0 || rep.Findings[0].AssetClass != "unclassified" {
		t.Fatalf("no classes declared = %+v, %+v, %v", rep.Assets, rep.Findings, err)
	}
	if _, err := classes.ReplaceForTarget(ctx, eng.TargetID.UUID, []assets.Class{{Match: sandbox.Targets{Hostnames: []string{"db.example.com"}},
		Criticality: assets.CrownJewel, DataClasses: []string{"pci"}, AvailabilitySensitive: true, Note: "billing"}}); err != nil {
		t.Fatal(err)
	}
	rep, err = b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	if c := rep.Assets.Classes; len(c) != 1 || c[0].Criticality != "crown_jewel" || !c[0].Durable || c[0].DeclaredBy != pgdb.AssetsByOperator ||
		c[0].Matches[0] != "db.example.com" || !c[0].AvailabilitySensitive {
		t.Errorf("asset context = %+v", c)
	}
	got := map[string]string{}
	for _, f := range rep.Findings {
		got[f.Asset] = f.AssetClass
	}
	if got["https://db.example.com/login"] != "crown_jewel (hostname db.example.com)" || got["other.test"] != "unclassified" {
		t.Errorf("finding classes = %v", got)
	}

	if _, err := pool.Exec(ctx, `UPDATE harness.asset_classes SET match = '"x"'`); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Build(ctx, eng.ID, BuildOptions{GeneratedAt: at}); err == nil {
		t.Error("a report built over unreadable asset classes succeeded")
	}
}
