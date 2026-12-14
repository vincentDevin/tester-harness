package postgres

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestDetectionResultsNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewDetectionResults(nil) != nil {
		t.Error("NewDetectionResults(nil) should be nil")
	}
	var s *DetectionResults
	if _, err := s.Record(ctx, RecordDetectionInput{}); err == nil {
		t.Error("Record nil")
	}
	if _, err := s.ListForEngagement(ctx, 1, 0); err == nil {
		t.Error("ListForEngagement nil")
	}
	c := NewDetectionResults(covbClosedPool(t))
	if _, err := c.Record(ctx, RecordDetectionInput{EngagementID: 1, ExploitAttemptID: 1, ATTCKTechniqueID: "T1210", Source: "x"}); err == nil {
		t.Error("Record closed")
	}
	if _, err := c.Record(ctx, RecordDetectionInput{EngagementID: 1, Source: "x"}); err == nil ||
		!strings.Contains(err.Error(), "observation_id or exploit_attempt_id") {
		t.Errorf("Record with neither observation nor attempt = %v", err)
	}
	if _, err := c.ListForEngagement(ctx, 1, 0); err == nil {
		t.Error("ListForEngagement closed")
	}
}

func TestDetectionResultsRecordUpsertAndList(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	ctx := context.Background()

	bad := baseDetection(eng, att, executedAt)
	bad.ATTCKTechniqueID = "bogus"
	if _, err := store.Record(ctx, bad); err == nil || !strings.Contains(err.Error(), "detection result") {
		t.Errorf("bad technique = %v", err)
	}

	// Blank verdict and status default to the conservative values.
	in := baseDetection(eng, att, executedAt)
	in.Verdict, in.QueryStatus = " ", ""
	def, err := store.Record(ctx, in)
	if err != nil || def.Verdict != "unknown" || def.QueryStatus != "error" || def.Detected() || def.Conclusive() ||
		len(def.EvidenceAddresses) != 0 || def.DetectionLatencyMS != nil {
		t.Fatalf("default = %+v %v", def, err)
	}

	// The same (attempt, source) pair is updated in place.
	from, to := executedAt.Add(-time.Minute), executedAt.Add(time.Minute)
	seen := executedAt.Add(1500 * time.Millisecond)
	up := baseDetection(eng, att, executedAt)
	up.Verdict, up.QueryStatus = "detected", "answered"
	up.QueryWindowFrom, up.QueryWindowTo = &from, &to
	up.AlertRef, up.AlertSeverity, up.AlertCount, up.ObservedAt = " alert-1 ", "high", 2, &seen
	up.SourceVersion, up.AdjudicatedBy, up.Notes = "1.0", "analyst", "n"
	up.EvidenceAddresses = []string{"sha256:aa"}
	got, err := store.Record(ctx, up)
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if got.ID != def.ID || !got.Detected() || !got.Conclusive() || got.AlertRef != "alert-1" || got.AlertCount != 2 ||
		got.DetectionLatencyMS == nil || *got.DetectionLatencyMS != 1500 || got.SourceVersion != "1.0" ||
		got.AdjudicatedBy != "analyst" || len(got.EvidenceAddresses) != 1 || got.ATTCKTechniqueID != "T1210" {
		t.Errorf("upserted = %+v", got)
	}

	other := baseDetection(eng, att, executedAt)
	other.Source = "second"
	if _, err := store.Record(ctx, other); err != nil {
		t.Fatal(err)
	}

	list, err := store.ListForEngagement(ctx, eng.ID, 0)
	if err != nil || len(list) != 2 || list[0].Source != "second" {
		t.Errorf("list = %+v %v", list, err)
	}
	if l, _ := store.ListForEngagement(ctx, eng.ID, 1); len(l) != 1 {
		t.Errorf("limited = %d", len(l))
	}
	if l, _ := store.ListForEngagement(ctx, eng.ID, 5000); len(l) != 2 {
		t.Errorf("over-cap limit = %d", len(l))
	}
	if l, _ := store.ListForEngagement(ctx, 424242, 0); len(l) != 0 {
		t.Errorf("other engagement = %d", len(l))
	}
}
