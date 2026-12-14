package postgres

import (
	"context"
	"sort"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/attck/toolmap"
)

func TestTechniqueObservationsNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewTechniqueObservations(nil) != nil {
		t.Error("NewTechniqueObservations(nil) should be nil")
	}
	var s *TechniqueObservations
	if _, err := s.Upsert(ctx, ObserveInput{}); err == nil {
		t.Error("nil Upsert should error")
	}
	if _, err := s.ListForEngagement(ctx, 1, 0); err == nil {
		t.Error("nil ListForEngagement should error")
	}
	if _, err := s.ByRef(ctx, ObservationKindBeaconTest, 1); err == nil {
		t.Error("nil ByRef should error")
	}
	c := NewTechniqueObservations(covbClosedPool(t))
	if _, err := c.Upsert(ctx, ObserveInput{Kind: ObservationKindExploitAttempt, RefID: 1, EngagementID: 1}); err == nil {
		t.Error("Upsert on a closed pool should error")
	}
	if _, err := c.ListForEngagement(ctx, 1, 0); err == nil {
		t.Error("ListForEngagement on a closed pool should error")
	}
}

func TestTechniqueObservationUpsertAndList(t *testing.T) {
	t.Parallel()
	_, pool, eng := seedAttemptFixture(t, "observations")
	ctx := context.Background()
	s := NewTechniqueObservations(pool)

	if _, err := s.Upsert(ctx, ObserveInput{EngagementID: eng.ID, Kind: "nonsense", RefID: 1}); err == nil ||
		!strings.Contains(err.Error(), "unknown kind") {
		t.Errorf("unknown kind = %v", err)
	}
	if _, err := s.Upsert(ctx, ObserveInput{EngagementID: eng.ID, Kind: ObservationKindToolRun, RefID: 1, ATTCKTechniqueID: "bogus"}); err == nil {
		t.Errorf("invalid technique should error, got nil")
	}

	started := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)
	first, err := s.Upsert(ctx, ObserveInput{
		EngagementID: eng.ID, Kind: ObservationKindExploitAttempt, RefID: 10,
		ATTCKTechniqueID: "T1210", Asset: "10.0.0.5", StartedAt: started,
	})
	if err != nil {
		t.Fatalf("first upsert: %v", err)
	}
	if first.ATTCKTechniqueID != "T1210" || first.Asset != "10.0.0.5" || first.FinishedAt != nil || !first.StartedAt.Equal(started) {
		t.Fatalf("first = %+v", first)
	}

	// Re-observing the same subject keeps the id and started_at, but refreshes
	// asset, marker, vantage and finished_at.
	fin := started.Add(30 * time.Second)
	again, err := s.Upsert(ctx, ObserveInput{
		EngagementID: eng.ID, Kind: ObservationKindExploitAttempt, RefID: 10,
		ATTCKTechniqueID: "T1210", Asset: "host-b", Marker: "m1", Vantage: "sbx",
		StartedAt: started.Add(time.Hour), FinishedAt: &fin,
	})
	if err != nil {
		t.Fatalf("re-upsert: %v", err)
	}
	if again.ID != first.ID {
		t.Errorf("re-observe changed id %d -> %d", first.ID, again.ID)
	}
	if !again.StartedAt.Equal(started) {
		t.Errorf("started_at moved on re-observe: %v != %v", again.StartedAt, started)
	}
	if again.Asset != "host-b" || again.Marker != "m1" || again.Vantage != "sbx" || again.FinishedAt == nil {
		t.Errorf("re-observe did not refresh fields: %+v", again)
	}

	// A different subject is a different row.
	if _, err := s.Upsert(ctx, ObserveInput{
		EngagementID: eng.ID, Kind: ObservationKindBeaconTest, RefID: 11, ATTCKTechniqueID: "T1053.003",
		StartedAt: started.Add(2 * time.Hour),
	}); err != nil {
		t.Fatalf("second subject: %v", err)
	}

	list, err := s.ListForEngagement(ctx, eng.ID, 0)
	if err != nil || len(list) != 2 {
		t.Fatalf("list = %d (%v)", len(list), err)
	}
	// Newest started_at first.
	if list[0].Kind != ObservationKindBeaconTest {
		t.Errorf("ordering wrong: %+v", list)
	}
	if l, _ := s.ListForEngagement(ctx, eng.ID, 1); len(l) != 1 {
		t.Errorf("limit 1 = %d", len(l))
	}
	if l, _ := s.ListForEngagement(ctx, eng.ID, 999999); len(l) != 2 {
		t.Errorf("over-cap limit = %d", len(l))
	}
	if l, _ := s.ListForEngagement(ctx, 424242, 0); len(l) != 0 {
		t.Errorf("other engagement = %d", len(l))
	}
}

// TestExploitAttemptObservedOnlyWhenExecuted: an executed attempt becomes a
// technique observation; a dry run puts nothing on the wire, so it must not.
func TestExploitAttemptObservedOnlyWhenExecuted(t *testing.T) {
	t.Parallel()
	attempts, pool, eng := seedAttemptFixture(t, "attempt-observe")
	ctx := context.Background()
	obs := NewTechniqueObservations(pool)

	dry, err := attempts.Record(ctx, RecordAttemptInput{
		EngagementID: eng.ID, TargetAsset: "10.0.0.9", Technique: "t", ATTCKTechniqueID: "T1210",
		Mode: AttemptModeDryRun, Outcome: OutcomePlanned,
	})
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if l, _ := obs.ListForEngagement(ctx, eng.ID, 0); len(l) != 0 {
		t.Fatalf("a dry run created %d observations, want 0", len(l))
	}

	var authID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO harness.authorizations
			(title, client_name, document, document_sha256, size_bytes, attested_by, attested_at)
		VALUES ('engagement letter', 'Example Corp', '\x00'::bytea, $1, 1, 'operator', now())
		RETURNING id`, strings.Repeat("a", 64)).Scan(&authID); err != nil {
		t.Fatalf("seed authorization: %v", err)
	}
	exec, err := attempts.Record(ctx, RecordAttemptInput{
		EngagementID: eng.ID, TargetAsset: "10.0.0.9", Technique: "exploit/x", ATTCKTechniqueID: "T1210",
		Mode: AttemptModeExecuted, Outcome: OutcomeSucceeded, PredicateKind: "session_opened",
		Operator: "operator", AuthorizationID: &authID,
	})
	if err != nil {
		t.Fatalf("executed: %v", err)
	}
	l, err := obs.ListForEngagement(ctx, eng.ID, 0)
	if err != nil || len(l) != 1 {
		t.Fatalf("executed attempt observations = %d (%v)", len(l), err)
	}
	if l[0].Kind != ObservationKindExploitAttempt || l[0].RefID != exec.ID || l[0].ATTCKTechniqueID != "T1210" {
		t.Errorf("observation = %+v", l[0])
	}
	_ = dry
}

// TestBeaconDeployObserved: deploying a persistence/beacon test records it as a
// technique observation so it is adjudicable and charted.
func TestBeaconDeployObserved(t *testing.T) {
	t.Parallel()
	_, pool, eng := seedAttemptFixture(t, "beacon-observe")
	ctx := context.Background()
	pt := NewPersistenceTests(pool)
	row, err := pt.Create(ctx, PersistenceTest{
		EngagementID: eng.ID, Box: "sbx-1", Target: "t", TechniqueID: "linux-cron-beacon",
		ATTCK: "T1053.003", Kind: "persistence", Marker: "HARNESS-xyz",
		TeardownCmd: "true", ExpiresAt: time.Now().Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := pt.MarkDeployed(ctx, row.ID, time.Now().UTC()); err != nil {
		t.Fatalf("mark deployed: %v", err)
	}
	l, err := NewTechniqueObservations(pool).ListForEngagement(ctx, eng.ID, 0)
	if err != nil || len(l) != 1 {
		t.Fatalf("beacon observations = %d (%v)", len(l), err)
	}
	if l[0].Kind != ObservationKindBeaconTest || l[0].RefID != row.ID || l[0].ATTCKTechniqueID != "T1053.003" ||
		l[0].Asset != "sbx-1" || l[0].Marker != "HARNESS-xyz" {
		t.Errorf("beacon observation = %+v", l[0])
	}
	if got, err := NewTechniqueObservations(pool).ByRef(ctx, ObservationKindBeaconTest, row.ID); err != nil || got.ID != l[0].ID {
		t.Errorf("ByRef = %+v (%v), want observation %d", got, err, l[0].ID)
	}
	if _, err := NewTechniqueObservations(pool).ByRef(ctx, ObservationKindToolRun, row.ID); err == nil {
		t.Error("ByRef of a kind that produced nothing should error")
	}
	// MarkDeployed on a missing row still reports not found.
	if err := pt.MarkDeployed(ctx, 999999, time.Now()); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing row = %v", err)
	}
}

// TestToolRunObservedPerTechnique: a tool run attributed to ATT&CK techniques
// becomes one observation per technique; an unmapped tool makes none.
func TestToolRunObservedPerTechnique(t *testing.T) {
	t.Parallel()
	_, pool, eng := seedAttemptFixture(t, "toolrun-observe")
	ctx := context.Background()
	runs := NewToolRuns(pool)
	obs := NewTechniqueObservations(pool)

	// Pick any mapped tool from the static map.
	var mapped string
	for tool, techs := range toolmap.All() {
		if len(techs) > 0 {
			mapped = tool
			break
		}
	}
	if mapped == "" {
		t.Skip("no mapped tool in toolmap")
	}
	want := append([]string(nil), toolmap.Techniques(mapped)...)

	id, err := runs.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: mapped, ExecutionID: "ex-1"})
	if err != nil {
		t.Fatalf("record mapped tool run: %v", err)
	}
	l, err := obs.ListForEngagement(ctx, eng.ID, 0)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(l) != len(want) {
		t.Fatalf("mapped tool %q produced %d observations, want %d", mapped, len(l), len(want))
	}
	var gotTechs []string
	for _, o := range l {
		if o.Kind != ObservationKindToolRun || o.RefID != id || o.Marker != "ex-1" {
			t.Errorf("tool-run observation = %+v", o)
		}
		gotTechs = append(gotTechs, o.ATTCKTechniqueID)
	}
	sort.Strings(gotTechs)
	sort.Strings(want)
	if strings.Join(gotTechs, ",") != strings.Join(want, ",") {
		t.Errorf("techniques = %v, want %v", gotTechs, want)
	}

	// An unmapped tool exercises no known technique: no observation.
	if _, err := runs.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "definitely-not-a-mapped-tool"}); err != nil {
		t.Fatalf("record unmapped tool run: %v", err)
	}
	if l2, _ := obs.ListForEngagement(ctx, eng.ID, 0); len(l2) != len(want) {
		t.Errorf("unmapped tool changed observation count to %d", len(l2))
	}
}
