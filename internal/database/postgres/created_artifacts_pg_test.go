package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/artifactledger"
	"tester-harness/internal/events"
)

func TestCreatedArtifactsStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	eng, err := engs.Start(ctx, Engagement{Name: "ledger", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	store := NewCreatedArtifacts(pool)
	var published []events.ActivityEvent
	store.SetAudit(func(ev events.ActivityEvent) { published = append(published, ev) })

	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	art, err := store.Create(ctx, artifactledger.Artifact{
		EngagementID: eng.ID, Kind: artifactledger.KindUploadedFile, Label: "shell.php", Box: "lab-box",
		Target: "app.example.com", Locator: "/var/www/shell.php",
		Teardown: "rm -f /var/www/shell.php", Verify: "test -e /var/www/shell.php && echo present",
		Status: artifactledger.StatusOutstanding, CreatedAt: now,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if art.ID == 0 || art.EngagementID != eng.ID || art.Status != artifactledger.StatusOutstanding ||
		art.Kind != artifactledger.KindUploadedFile || art.Box != "lab-box" || art.Target != "app.example.com" ||
		art.Locator != "/var/www/shell.php" || art.CreatedAt.IsZero() || art.TornDownAt != nil {
		t.Errorf("created = %+v", art)
	}
	got, err := store.Get(ctx, art.ID)
	if err != nil || got.ID != art.ID || got.Label != "shell.php" {
		t.Errorf("Get = %+v, %v", got, err)
	}
	if _, err := store.Get(ctx, 999999); !errors.Is(err, artifactledger.ErrNotFound) {
		t.Errorf("missing Get err = %v", err)
	}
	// Ref lookup and uniqueness.
	ref := art
	ref.ID, ref.Label = 0, "ref"
	refID := int64(77)
	ref.RefKind, ref.RefID = artifactledger.RefKindPersistenceTest, &refID
	refArt, err := store.Create(ctx, ref)
	if err != nil {
		t.Fatalf("Create ref: %v", err)
	}
	if refArt.RefID == nil || *refArt.RefID != 77 {
		t.Errorf("ref artifact = %+v", refArt)
	}
	byRef, err := store.ByRef(ctx, artifactledger.RefKindPersistenceTest, 77)
	if err != nil || byRef.ID != refArt.ID {
		t.Errorf("ByRef = %+v, %v", byRef, err)
	}
	if _, err := store.ByRef(ctx, artifactledger.RefKindPersistenceTest, 78); !errors.Is(err, artifactledger.ErrNotFound) {
		t.Errorf("missing ByRef err = %v", err)
	}
	if _, err := store.Create(ctx, ref); err == nil {
		t.Error("duplicate ref accepted")
	}
	list, err := store.ListByEngagement(ctx, eng.ID)
	if err != nil || len(list) != 2 {
		t.Errorf("List = %+v, %v", list, err)
	}
	otherList, err := store.ListByEngagement(ctx, eng.ID+100)
	if err != nil || len(otherList) != 0 {
		t.Errorf("other engagement list = %+v, %v", otherList, err)
	}
	if _, err := store.Create(ctx, artifactledger.Artifact{EngagementID: eng.ID, Kind: "bogus", Label: "x", Box: "b", Teardown: "t"}); err == nil {
		t.Error("bad kind accepted by store")
	}
	// Mark torn down with event; repeat is idempotent.
	td, err := store.MarkTornDown(ctx, art.ID, "verified removed", now)
	if err != nil || td.Status != artifactledger.StatusTornDown || td.TornDownAt == nil || td.Note != "verified removed" {
		t.Fatalf("MarkTornDown = %+v, %v", td, err)
	}
	again, err := store.MarkTornDown(ctx, art.ID, "again", now.Add(time.Minute))
	if err != nil || again.Status != artifactledger.StatusTornDown || again.Note != "verified removed" {
		t.Errorf("repeat MarkTornDown = %+v, %v", again, err)
	}
	// Mark outstanding does not downgrade torn-down.
	downgrade, err := store.MarkOutstanding(ctx, art.ID, "downgrade")
	if err != nil || downgrade.Status != artifactledger.StatusTornDown {
		t.Errorf("MarkOutstanding on torn down = %+v, %v", downgrade, err)
	}
	// Outstanding update on a live artifact.
	outst, err := store.MarkOutstanding(ctx, refArt.ID, "manual cleanup")
	if err != nil || outst.Status != artifactledger.StatusOutstanding || outst.Note != "manual cleanup" {
		t.Errorf("MarkOutstanding = %+v, %v", outst, err)
	}
	if _, err := store.MarkTornDown(ctx, 999999, "x", now); !errors.Is(err, artifactledger.ErrNotFound) {
		t.Errorf("missing MarkTornDown err = %v", err)
	}
	if _, err := store.MarkOutstanding(ctx, 999999, "x"); !errors.Is(err, artifactledger.ErrNotFound) {
		t.Errorf("missing MarkOutstanding err = %v", err)
	}
	// Close-out report event.
	report := artifactledger.Report{
		EngagementID: eng.ID, Total: 2, TornDown: 1, Outstanding: 1,
		Artifacts: []artifactledger.Result{
			{ArtifactID: art.ID, Kind: art.Kind, Label: art.Label, Box: art.Box, Status: artifactledger.StatusTornDown, Verified: true, Note: "verified removed"},
			{ArtifactID: refArt.ID, Kind: refArt.Kind, Label: refArt.Label, Box: refArt.Box, Status: artifactledger.StatusOutstanding, Note: "manual cleanup"},
		},
	}
	if err := store.RecordReport(ctx, eng.ID, report); err != nil {
		t.Fatalf("RecordReport: %v", err)
	}
	// Check the hash-chained rows and payloads.
	rows, err := pool.Query(ctx, `SELECT event_type, payload::text FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type IN ($2,$3,$4,$5) ORDER BY id`, eng.ID,
		events.TypeArtifactLedgerCreated, events.TypeArtifactTornDown, events.TypeArtifactOutstanding, events.TypeArtifactCloseoutReport)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var typ, payload string
		if err := rows.Scan(&typ, &payload); err != nil {
			t.Fatal(err)
		}
		counts[typ]++
		if strings.Contains(payload, "rm -f /var/www/shell.php") || strings.Contains(payload, "test -e /var/www/shell.php") {
			t.Errorf("event payload carries teardown/verify commands: %s", payload)
		}
		var p map[string]any
		_ = json.Unmarshal([]byte(payload), &p)
		switch typ {
		case events.TypeArtifactLedgerCreated:
			if p["kind"] == nil || p["artifact_id"] == nil || p["box"] == nil {
				t.Errorf("created payload = %s", payload)
			}
		case events.TypeArtifactTornDown:
			if p["status"] != artifactledger.StatusTornDown || p["note"] != "verified removed" {
				t.Errorf("torn down payload = %s", payload)
			}
		case events.TypeArtifactOutstanding:
			if p["status"] != artifactledger.StatusOutstanding || p["note"] != "manual cleanup" {
				t.Errorf("outstanding payload = %s", payload)
			}
		case events.TypeArtifactCloseoutReport:
			if p["total"] != float64(2) || p["torn_down"] != float64(1) || p["outstanding"] != float64(1) {
				t.Errorf("report payload = %s", payload)
			}
			arts, ok := p["artifacts"].([]any)
			if !ok || len(arts) != 2 {
				t.Errorf("report artifacts = %s", payload)
			}
		}
	}
	if counts[events.TypeArtifactLedgerCreated] != 2 || counts[events.TypeArtifactTornDown] != 1 ||
		counts[events.TypeArtifactOutstanding] != 1 || counts[events.TypeArtifactCloseoutReport] != 1 {
		t.Errorf("event counts = %v", counts)
	}
	if len(published) < 5 {
		t.Errorf("published %d events, want all ledger events", len(published))
	}
	// Nil store errors.
	var nilStore *CreatedArtifacts
	if _, err := nilStore.Create(ctx, artifactledger.Artifact{}); err == nil {
		t.Error("nil Create succeeded")
	}
	if _, err := nilStore.Get(ctx, 1); err == nil {
		t.Error("nil Get succeeded")
	}
	if _, err := nilStore.ByRef(ctx, "x", 1); err == nil {
		t.Error("nil ByRef succeeded")
	}
	if _, err := nilStore.ListByEngagement(ctx, 1); err == nil {
		t.Error("nil List succeeded")
	}
	if _, err := nilStore.MarkTornDown(ctx, 1, "x", now); err == nil {
		t.Error("nil MarkTornDown succeeded")
	}
	if _, err := nilStore.MarkOutstanding(ctx, 1, "x"); err == nil {
		t.Error("nil MarkOutstanding succeeded")
	}
	if err := nilStore.RecordReport(ctx, 1, artifactledger.Report{}); err == nil {
		t.Error("nil RecordReport succeeded")
	}
}
