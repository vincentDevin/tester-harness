package serve

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/assets"
	"tester-harness/internal/cve"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/priority"
	"tester-harness/internal/report"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

// TestAssetClassesDrivePriority: declaring what an asset is worth re-decides
// the findings on it, keeps the earlier decision, and shows in the report.
func TestAssetClassesDrivePriority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	fp, classes := pgdb.NewFindingPriority(pool), pgdb.NewAssetClasses(pool)
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "asset-prio", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID, Title: "Unauthenticated RCE", Severity: "CRITICAL", Fingerprint: "fp-asset",
		CVSSVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Evidence: map[string]any{"target": "https://db.example.com/login"},
	})
	if err != nil {
		t.Fatal(err)
	}
	first, err := fp.Recompute(ctx, fid)
	if err != nil || first.Current.Outcome != priority.OutcomeTrack || first.Current.Inputs.Asset != priority.Unknown {
		t.Fatalf("unclassified decision = %+v, %v", first.Current, err)
	}

	bus := events.NewMemBusWithDrain(nil, 32, events.DrainConfig{}, zap.NewNop())
	ap := assetPriority{store: fp, bus: bus, log: zap.NewNop()}
	jewel := []assets.Class{{Match: sandbox.Targets{Hostnames: []string{"db.example.com"}}, Criticality: assets.CrownJewel}}
	if _, err := classes.ReplaceForEngagement(ctx, eng.ID, jewel); err != nil {
		t.Fatal(err)
	}
	ap.handle(ctx, events.ActivityEvent{Type: events.TypeAssetClassesChanged, EngagementID: eng.ID})
	moved := bus.Recent(events.Filter{Type: events.TypeFindingPriorityChanged})
	if len(moved) != 1 || moved[0].EngagementID != eng.ID || moved[0].Payload[events.PayloadToOutcome] != string(priority.OutcomeAct) ||
		moved[0].Payload[events.PayloadFromOutcome] != string(priority.OutcomeTrack) || moved[0].Source != events.SourceSystem {
		t.Fatalf("finding_priority_changed = %+v", moved)
	}
	if hist, _ := fp.HistoryFor(ctx, fid, 10); len(hist) != 2 || hist[0].Inputs.Asset != priority.AssetCritical {
		t.Errorf("history = %+v, want the crown-jewel decision over the unclassified one", hist)
	}
	ap.handle(ctx, events.ActivityEvent{Type: events.TypeAssetClassesChanged, EngagementID: eng.ID})
	if n := len(bus.Recent(events.Filter{Type: events.TypeFindingPriorityChanged})); n != 1 {
		t.Errorf("an unchanged class re-published %d decisions", n)
	}

	rep, err := func() (report.Report, error) {
		b := report.NewBuilder(engs, pgdb.NewToolRuns(pool), nil)
		b.SetAssetClasses(classes)
		return b.Build(ctx, eng.ID, report.BuildOptions{GeneratedAt: time.Now()})
	}()
	if err != nil || rep.Assets == nil || len(rep.Assets.Classes) != 1 || len(rep.Findings) != 1 ||
		rep.Findings[0].AssetClass != "crown_jewel (hostname db.example.com)" {
		t.Fatalf("report = %+v, %v", rep.Findings, err)
	}

	// A target's class reaches its open engagements' findings.
	if _, err := classes.ReplaceForEngagement(ctx, eng.ID, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := classes.ReplaceForTarget(ctx, eng.TargetID.UUID, []assets.Class{
		{Match: sandbox.Targets{Hostnames: []string{".example.com"}}, Criticality: assets.High}}); err != nil {
		t.Fatal(err)
	}
	ap.handle(ctx, events.ActivityEvent{Type: events.TypeAssetClassesChanged, TargetID: eng.TargetID.UUID.String()})
	moved = bus.Recent(events.Filter{Type: events.TypeFindingPriorityChanged})
	if last := moved[len(moved)-1]; len(moved) != 2 || last.Payload[events.PayloadToOutcome] != string(priority.OutcomeAttend) ||
		!slices.Contains(last.Payload[events.PayloadChangedInputs].([]string), "asset") {
		t.Errorf("after the target's class = %+v", moved)
	}
	ap.handle(ctx, events.ActivityEvent{Type: events.TypeAssetClassesChanged, TargetID: "not-a-uuid"})
	ap.handle(ctx, events.ActivityEvent{Type: events.TypeAssetClassesChanged, EngagementID: 1 << 40})
	if n := len(bus.Recent(events.Filter{Type: events.TypeFindingPriorityChanged})); n != 2 {
		t.Errorf("a malformed or unknown change published decisions: %d", n)
	}

	runCtx, cancel := context.WithCancel(ctx)
	cancel()
	ap.run(runCtx)
	assetPriority{}.run(ctx)
}

// A known exploited catalogue import re-decides the findings naming its
// CVEs, and publishes each that moved.
func TestKnownExploitedImportDrivesPriority(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "kev-serve", Target: "kev.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	fid, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Auth bypass (CVE-2026-93001)", Severity: "HIGH", Fingerprint: "fp-kev-serve"})
	if err != nil {
		t.Fatal(err)
	}
	fp := pgdb.NewFindingPriority(pool)
	if _, err := fp.Recompute(ctx, fid); err != nil {
		t.Fatal(err)
	}
	if err := pgdb.NewExploitIntel(pool).PutKEV(ctx, []cve.KEVEntry{{CVE: "CVE-2026-93001"}}, "2026-04-02", strings.Repeat("a", 64)); err != nil {
		t.Fatal(err)
	}
	bus := events.NewMemBusWithDrain(nil, 32, events.DrainConfig{}, zap.NewNop())
	ap := assetPriority{store: fp, bus: bus, log: zap.NewNop()}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { ap.run(runCtx); close(done) }()
	deadline := time.Now().Add(10 * time.Second)
	for len(bus.Recent(events.Filter{Type: events.TypeFindingPriorityChanged})) == 0 && time.Now().Before(deadline) {
		bus.Publish(events.ActivityEvent{Type: events.TypeCVEImported, Payload: map[string]any{"format": "osv"}})
		bus.Publish(events.ActivityEvent{Type: events.TypeCVEImported, Payload: map[string]any{"format": "kev"}})
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done
	moved := bus.Recent(events.Filter{Type: events.TypeFindingPriorityChanged})
	if len(moved) != 1 || moved[0].Payload[events.PayloadFindingID] != fid {
		t.Fatalf("finding_priority_changed = %+v", moved)
	}
	if rec, err := fp.LatestFor(ctx, fid); err != nil || rec.Inputs.Exploitation != priority.ExploitationActive {
		t.Errorf("the finding's exploitation = %v, %v; want active", rec.Inputs.Exploitation, err)
	}
}

func TestAssetPriorityLogsStoreFailures(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	pool.Close()
	ap := assetPriority{
		store: pgdb.NewFindingPriority(pool),
		bus:   events.NewMemBusWithDrain(nil, 8, events.DrainConfig{}, zap.NewNop()),
		log:   zap.NewNop(),
	}
	ap.knownExploited(ctx)
	ap.handle(ctx, events.ActivityEvent{Type: events.TypeAssetClassesChanged, EngagementID: 1})
}
