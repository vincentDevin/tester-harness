package grid

import (
	"context"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

func TestAugmentCampaign(t *testing.T) {
	t.Parallel()
	got := augmentCampaign(
		[]string{"T1190", " ", "t1059"},
		[]string{"T1059", "T1046"},
		attemptTechniques([]pgdb.ExploitAttempt{{ATTCKTechniqueID: "T1046"}, {ATTCKTechniqueID: "T1210"}, {}}),
		observedTechniques([]pgdb.TechniqueObservation{{ATTCKTechniqueID: "T1210"}, {ATTCKTechniqueID: "T1053.003"}}),
	)
	if want := "T1190,t1059,T1046,T1210,T1053.003"; strings.Join(got, ",") != want {
		t.Errorf("augmentCampaign = %v, want %s (declared first, case-insensitive dedupe)", got, want)
	}
}

func TestForEngagementWithNoStores(t *testing.T) {
	t.Parallel()
	g := ForEngagement(context.Background(), Stores{}, 7)
	if g.EngagementID != 7 || g.Summary.CampaignSize != 0 || len(g.Cells) != 0 {
		t.Errorf("grid with no stores = %+v, want an empty grid for engagement 7", g.Summary)
	}
}

func TestForEngagementLoadsEveryStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "grid-load", Target: "grid.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	campaign := pgdb.NewCampaignTechniques(pool)
	if _, err := campaign.Add(ctx, eng.ID, []string{"T1053.003"}, "plan", "operator"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "exposed", Severity: "high", Fingerprint: "fp-grid", ATTCKTechniqueID: "T1190"}); err != nil {
		t.Fatal(err)
	}
	observations := pgdb.NewTechniqueObservations(pool)
	obs, err := observations.Upsert(ctx, pgdb.ObserveInput{EngagementID: eng.ID, Kind: pgdb.ObservationKindBeaconTest,
		RefID: 1, ATTCKTechniqueID: "T1053.003", Asset: "box-a", Marker: "m-1", StartedAt: time.Now()})
	if err != nil {
		t.Fatal(err)
	}
	detections := pgdb.NewDetectionResults(pool)
	if _, err := detections.Record(ctx, pgdb.RecordDetectionInput{EngagementID: eng.ID, ObservationID: obs.ID,
		AttemptExecutedAt: obs.StartedAt, ATTCKTechniqueID: "T1053.003", Source: "manual", Verdict: "detected",
		QueryStatus: "answered", AlertRef: "alert-1"}); err != nil {
		t.Fatal(err)
	}

	g := ForEngagement(ctx, Stores{Campaign: campaign, Attempts: pgdb.NewExploitAttempts(pool), Detections: detections,
		Observations: observations, Findings: engs}, eng.ID)
	if g.Summary.CampaignSize != 2 || g.Summary.Planned != 1 || g.Summary.Detected != 1 {
		t.Fatalf("summary = %+v, want the planned beacon technique detected plus the finding's technique", g.Summary)
	}
	var beacon bool
	for _, c := range g.Cells {
		if c.ATTCKTechniqueID == "T1053.003" && c.State == StateDetected && strings.Join(c.Kinds, ",") == pgdb.ObservationKindBeaconTest {
			beacon = true
		}
	}
	if !beacon {
		t.Errorf("no detected beacon_test cell for T1053.003 in %+v", g.Cells)
	}
}

func TestFindingTechniquesReadFailureChartsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	engs := pgdb.NewEngagements(pool)
	pool.Close()
	if got := findingTechniques(ctx, engs, 1); got != nil {
		t.Errorf("findingTechniques on a closed pool = %v, want nil", got)
	}
}
