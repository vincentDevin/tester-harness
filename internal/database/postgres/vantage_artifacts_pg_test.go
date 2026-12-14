package postgres

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"tester-harness/internal/events"
	"tester-harness/internal/vantage"
)

func TestVantageArtifactsStore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool := newTestPool(t)
	engs := NewEngagements(pool)
	engs.SetTargets(NewTargets(pool))
	eng, err := engs.Start(ctx, Engagement{Name: "vantage", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	store := NewVantageArtifacts(pool)
	var published []events.ActivityEvent
	store.SetAudit(func(ev events.ActivityEvent) { published = append(published, ev) })

	const value = "https://app.example.com/share?token=cap-secret-123"
	rec, err := store.Record(ctx, vantage.RecordInput{
		EngagementID: eng.ID, Kind: vantage.KindCapabilityURL, Label: "share link", Value: value,
		Vantage: "kl", Source: "capture",
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if rec.ID == 0 || rec.Digest != vantage.Digest(value) || rec.Vantage != "kl" || rec.Kind != vantage.KindCapabilityURL ||
		rec.Label != "share link" || rec.Source != "capture" || rec.UseCount != 0 || rec.LastUsedAt != nil {
		t.Errorf("recorded = %+v", rec)
	}
	raw, _ := json.Marshal(rec)
	if strings.Contains(string(raw), "cap-secret-123") {
		t.Errorf("record leaks the captured value: %s", raw)
	}
	// Re-recording the same value at the same vantage is idempotent and fills
	// in a label/source without duplicating the row.
	again, err := store.Record(ctx, vantage.RecordInput{
		EngagementID: eng.ID, Kind: vantage.KindCapabilityURL, Value: value, Vantage: "kl", Source: "recapture",
	})
	if err != nil || again.ID != rec.ID || again.Label != "share link" || again.Source != "recapture" {
		t.Errorf("re-record = %+v, %v; want id %d with kept label and new source", again, err, rec.ID)
	}

	// Digest lookup finds it for its engagement only.
	matches, err := store.FindByDigests(ctx, eng.ID, []string{vantage.Digest(value), vantage.Digest("other")})
	if err != nil || len(matches) != 1 || matches[0].ID != rec.ID || matches[0].Vantage != "kl" {
		t.Fatalf("FindByDigests = %+v, %v", matches, err)
	}
	if got, err := store.FindByDigests(ctx, eng.ID+1, []string{vantage.Digest(value)}); err != nil || len(got) != 0 {
		t.Errorf("other engagement lookup = %+v, %v; want none", got, err)
	}
	if got, err := store.FindByDigests(ctx, eng.ID, nil); err != nil || len(got) != 0 {
		t.Errorf("empty digests = %+v, %v", got, err)
	}
	list, err := store.ListForEngagement(ctx, eng.ID, "", 10)
	if err != nil || len(list) != 1 || list[0].ID != rec.ID {
		t.Errorf("ListForEngagement = %+v, %v", list, err)
	}
	if got, err := store.ListForEngagement(ctx, eng.ID, vantage.KindCredential, 10); err != nil || len(got) != 0 {
		t.Errorf("kind filter = %+v, %v; want none", got, err)
	}
	if _, err := store.ListForEngagement(ctx, eng.ID, "bogus", 10); err == nil {
		t.Error("unknown kind filter was accepted")
	}

	approvalID := int64(42)
	use := vantage.Use{
		ArtifactID: rec.ID, EngagementID: eng.ID, Kind: rec.Kind, Label: rec.Label,
		FromVantage: "kl", ToVantage: "la", Tool: "curl", ApprovalID: &approvalID, Approved: true,
	}
	if err := store.RecordUse(ctx, use); err != nil {
		t.Fatalf("RecordUse approved: %v", err)
	}
	// Refused use is recorded too, without touching last_used/use_count.
	use.Approved, use.Tool = false, "run_exploit"
	if err := store.RecordUse(ctx, use); err != nil {
		t.Fatalf("RecordUse refused: %v", err)
	}
	// Check the artifact's use stamps and the hash-chained rows.
	var useCount int64
	var lastUsed *string
	if err := pool.QueryRow(ctx, `SELECT use_count, last_used_at::text FROM harness.vantage_artifacts WHERE id = $1`, rec.ID).
		Scan(&useCount, &lastUsed); err != nil || useCount != 1 || lastUsed == nil {
		t.Errorf("after approved use: count=%d last=%v err=%v", useCount, lastUsed, err)
	}
	rows, err := pool.Query(ctx, `SELECT event_type, payload::text FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type IN ($2, $3) ORDER BY id`, eng.ID, events.TypeVantageArtifactRecorded, events.TypeCrossVantageReuse)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var artifactEvents, useEvents int
	for rows.Next() {
		var typ, payload string
		if err := rows.Scan(&typ, &payload); err != nil {
			t.Fatal(err)
		}
		switch typ {
		case events.TypeVantageArtifactRecorded:
			artifactEvents++
			var p map[string]any
			_ = json.Unmarshal([]byte(payload), &p)
			if p["kind"] != vantage.KindCapabilityURL || p["vantage"] != "kl" || p["digest"] != rec.Digest ||
				strings.Contains(payload, "cap-secret-123") {
				t.Errorf("captured event payload = %s", payload)
			}
		case events.TypeCrossVantageReuse:
			useEvents++
			var p map[string]any
			_ = json.Unmarshal([]byte(payload), &p)
			if p["from_vantage"] != "kl" || p["to_vantage"] != "la" || p["artifact_id"] == nil ||
				(p["approved"] == true && (p["approval_id"] != float64(42) || p["tool"] != "curl")) ||
				(p["approved"] == false && p["tool"] != "run_exploit") {
				t.Errorf("reuse event payload = %s", payload)
			}
		}
	}
	if artifactEvents != 2 || useEvents != 2 {
		t.Errorf("chained rows: %d artifact, %d reuse; want 2 and 2", artifactEvents, useEvents)
	}
	if len(published) < 4 {
		t.Errorf("published %d events, want capture + reuse events", len(published))
	}

	t.Run("nil and validation errors", func(t *testing.T) {
		var nilStore *VantageArtifacts
		if _, err := nilStore.Record(ctx, vantage.RecordInput{}); err == nil {
			t.Error("nil Record succeeded")
		}
		if _, err := nilStore.FindByDigests(ctx, 1, []string{"x"}); err == nil {
			t.Error("nil FindByDigests succeeded")
		}
		if _, err := nilStore.ListForEngagement(ctx, 1, "", 1); err == nil {
			t.Error("nil List succeeded")
		}
		if err := nilStore.RecordUse(ctx, vantage.Use{}); err == nil {
			t.Error("nil RecordUse succeeded")
		}
		bad := []vantage.RecordInput{
			{EngagementID: eng.ID, Kind: "bogus", Value: "x", Vantage: "kl"},
			{EngagementID: 0, Kind: vantage.KindCredential, Value: "x", Vantage: "kl"},
			{EngagementID: eng.ID, Kind: vantage.KindCredential, Value: "  ", Vantage: "kl"},
			{EngagementID: eng.ID, Kind: vantage.KindCredential, Value: strings.Repeat("x", 65<<10), Vantage: "kl"},
			{EngagementID: eng.ID, Kind: vantage.KindCredential, Value: "x", Vantage: " "},
			{EngagementID: eng.ID, Kind: vantage.KindCredential, Value: "x", Vantage: "kl", Label: strings.Repeat("x", 201)},
			{EngagementID: eng.ID, Kind: vantage.KindCredential, Value: "x", Vantage: "kl", Source: strings.Repeat("x", 201)},
		}
		for i, in := range bad {
			if _, err := store.Record(ctx, in); err == nil {
				t.Errorf("bad Record[%d] succeeded: %+v", i, in)
			}
		}
		badUses := []vantage.Use{
			{EngagementID: 0, ArtifactID: 1, FromVantage: "kl", ToVantage: "la"},
			{EngagementID: eng.ID, ArtifactID: 0, FromVantage: "kl", ToVantage: "la"},
			{EngagementID: eng.ID, ArtifactID: rec.ID, FromVantage: "", ToVantage: "la"},
			{EngagementID: eng.ID, ArtifactID: rec.ID, FromVantage: "kl", ToVantage: ""},
			{EngagementID: eng.ID, ArtifactID: 999999, FromVantage: "kl", ToVantage: "la", Approved: true},
		}
		for i, u := range badUses {
			if err := store.RecordUse(ctx, u); err == nil {
				t.Errorf("bad RecordUse[%d] succeeded", i)
			}
		}
	})
}
