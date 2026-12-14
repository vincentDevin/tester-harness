package postgres

import (
	"context"
	"strings"
	"testing"
)

func TestPayloadArtifactsNilAndClosed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewPayloadArtifacts(nil) != nil {
		t.Error("NewPayloadArtifacts(nil) should be nil")
	}
	var s *PayloadArtifacts
	if _, err := s.Record(ctx, RecordPayloadInput{}); err == nil {
		t.Error("Record nil")
	}
	if _, err := s.ListForEngagement(ctx, 1, 0); err == nil {
		t.Error("ListForEngagement nil")
	}
	if _, err := s.ListRecent(ctx, 0); err == nil {
		t.Error("ListRecent nil")
	}
	c := NewPayloadArtifacts(covbClosedPool(t))
	if _, err := c.Record(ctx, RecordPayloadInput{EngagementID: 1, Status: PayloadPlanned}); err == nil {
		t.Error("Record closed")
	}
	if _, err := c.ListForEngagement(ctx, 1, 0); err == nil {
		t.Error("ListForEngagement closed")
	}
	if _, err := c.ListRecent(ctx, 0); err == nil {
		t.Error("ListRecent closed")
	}
}

func TestPayloadArtifactsRecordAndList(t *testing.T) {
	t.Parallel()
	attempts, pool, eng := seedAttemptFixture(t, "covb-payloads")
	store := NewPayloadArtifacts(pool)
	ctx := context.Background()

	if _, err := store.Record(ctx, RecordPayloadInput{Status: PayloadPlanned}); err == nil || !strings.Contains(err.Error(), "engagement_id is required") {
		t.Errorf("no engagement = %v", err)
	}
	if _, err := store.Record(ctx, RecordPayloadInput{EngagementID: eng.ID, Status: " "}); err == nil || !strings.Contains(err.Error(), "status is required") {
		t.Errorf("no status = %v", err)
	}
	// A generated artifact needs its authorization, approval and plan.
	if _, err := store.Record(ctx, RecordPayloadInput{EngagementID: eng.ID, TargetAsset: "a", Payload: "p", Format: "raw", Status: PayloadGenerated}); err == nil || !strings.Contains(err.Error(), "record payload artifact") {
		t.Errorf("unauthorized generated = %v", err)
	}

	planned, err := store.Record(ctx, RecordPayloadInput{
		EngagementID: eng.ID, TargetAsset: " 192.0.2.7 ", Payload: " reverse_tcp ", Format: " raw ",
		Status: PayloadPlanned, Operator: "op", Notes: "n",
	})
	if err != nil {
		t.Fatalf("Record planned: %v", err)
	}
	if planned.Built() || planned.TargetAsset != "192.0.2.7" || planned.Payload != "reverse_tcp" || planned.Format != "raw" ||
		planned.ArtifactSHA256 != "" || planned.ArtifactBytes != nil || len(planned.Options) != 0 || len(planned.Deconfliction) != 0 {
		t.Errorf("planned = %+v", planned)
	}

	plan, err := attempts.Record(ctx, RecordAttemptInput{EngagementID: eng.ID, TargetAsset: "192.0.2.7", Technique: "gen", Mode: AttemptModeDryRun, Outcome: OutcomePlanned})
	if err != nil {
		t.Fatal(err)
	}
	authID := seedAuthorization(t, pool, strings.Repeat("c", 64))
	approvalID := covbApproval(t, pool, eng.ID)
	size := int64(512)
	gen, err := store.Record(ctx, RecordPayloadInput{
		EngagementID: eng.ID, TargetAsset: "192.0.2.7", Payload: "reverse_tcp", Format: "elf",
		Options: map[string]any{"lport": 4444}, Deconfliction: map[string]any{"window": "night"},
		AuthorizationID: &authID, ApprovalRequestID: &approvalID, PlanAttemptID: &plan.ID,
		ArtifactSHA256: strings.Repeat("d", 64), ArtifactBytes: &size, Status: PayloadGenerated,
	})
	if err != nil {
		t.Fatalf("Record generated: %v", err)
	}
	if !gen.Built() || gen.ArtifactSHA256 != strings.Repeat("d", 64) || gen.ArtifactBytes == nil || *gen.ArtifactBytes != 512 ||
		gen.Options["lport"] != float64(4444) || gen.Deconfliction["window"] != "night" || gen.PlanAttemptID == nil {
		t.Errorf("generated = %+v", gen)
	}

	list, err := store.ListForEngagement(ctx, eng.ID, 0)
	if err != nil || len(list) != 2 || list[0].ID != gen.ID {
		t.Errorf("ListForEngagement = %+v %v", list, err)
	}
	if l, _ := store.ListForEngagement(ctx, eng.ID, 1); len(l) != 1 {
		t.Errorf("limited = %d", len(l))
	}
	if r, err := store.ListRecent(ctx, 0); err != nil || len(r) != 2 {
		t.Errorf("ListRecent = %d %v", len(r), err)
	}
	if r, _ := store.ListRecent(ctx, 1); len(r) != 1 {
		t.Errorf("ListRecent(1) = %d", len(r))
	}
}
