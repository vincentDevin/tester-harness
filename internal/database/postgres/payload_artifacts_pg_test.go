package postgres

import (
	"context"
	"strings"
	"testing"
	"time"
)

// C4 — the payload record. As with exploit attempts, the tests that matter are
// the negative ones: what makes this a control rather than a log is that the
// database refuses rows which would misrepresent what happened.

func seedPayloadFixture(t *testing.T, name string) (*PayloadArtifacts, *Pool, Engagement) {
	t.Helper()
	pool := newTestPool(t)
	eng := NewEngagements(pool)
	eng.SetTargets(NewTargets(pool))
	e, err := eng.Start(context.Background(), Engagement{
		Name: name, Target: name + ".example.com", Scope: []byte(`{}`),
	})
	if err != nil {
		t.Fatalf("Start engagement: %v", err)
	}
	return NewPayloadArtifacts(pool), pool, e
}

func seedApproval(t *testing.T, pool *Pool, engID int64) int64 {
	t.Helper()
	req, err := NewApprovals(pool).Create(context.Background(), CreateApprovalInput{
		EngagementID: engID, ToolName: "generate_payload",
		Args: map[string]any{}, Reason: "payloads require approval per artifact",
		ExpiresAt: time.Now().Add(5 * time.Minute),
	})
	if err != nil {
		t.Fatalf("seed approval: %v", err)
	}
	return req.ID
}

func seedPlan(t *testing.T, pool *Pool, engID int64) int64 {
	t.Helper()
	att, err := NewExploitAttempts(pool).Record(context.Background(), RecordAttemptInput{
		EngagementID: engID, TargetAsset: "10.0.0.5",
		Technique: "payload/windows/x64/meterpreter/reverse_tcp",
		Mode:      AttemptModeDryRun, Outcome: OutcomePlanned,
	})
	if err != nil {
		t.Fatalf("seed plan: %v", err)
	}
	return att.ID
}

func builtInput(engID, authID, approvalID, planID int64) RecordPayloadInput {
	size := int64(4096)
	return RecordPayloadInput{
		EngagementID: engID, TargetAsset: "10.0.0.5",
		Payload: "windows/x64/meterpreter/reverse_tcp", Format: "exe",
		Options:         map[string]any{"LHOST": "10.0.0.1", "LPORT": 4444},
		AuthorizationID: &authID, ApprovalRequestID: &approvalID, PlanAttemptID: &planID,
		ArtifactSHA256: strings.Repeat("a", 64), ArtifactBytes: &size,
		Deconfliction: map[string]any{"sha256": strings.Repeat("a", 64), "lport": 4444},
		Status:        PayloadGenerated,
	}
}

func TestPayloadArtifactRoundTrip(t *testing.T) {
	t.Parallel()
	store, pool, eng := seedPayloadFixture(t, "c4-roundtrip")
	ctx := context.Background()
	authID := seedAuthorization(t, pool, strings.Repeat("1", 64))

	rec, err := store.Record(ctx, builtInput(eng.ID, authID, seedApproval(t, pool, eng.ID), seedPlan(t, pool, eng.ID)))
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if !rec.Built() {
		t.Error("a generated row does not report as built")
	}
	if rec.Deconfliction["lport"] == nil {
		t.Errorf("the deconfliction record did not round trip: %+v", rec.Deconfliction)
	}
}

// The load-bearing constraint. A payload that exists must name both the
// authorization that covered it AND the approval that released it — for
// payloads, unlike exploitation, approval is per artifact and cannot come from
// an engagement-level clause.
func TestPayloadGeneratedRequiresAuthorizationAndApproval(t *testing.T) {
	t.Parallel()
	store, pool, eng := seedPayloadFixture(t, "c4-gates")
	ctx := context.Background()
	authID := seedAuthorization(t, pool, strings.Repeat("2", 64))
	approvalID := seedApproval(t, pool, eng.ID)
	planID := seedPlan(t, pool, eng.ID)

	t.Run("no authorization", func(t *testing.T) {
		in := builtInput(eng.ID, authID, approvalID, planID)
		in.AuthorizationID = nil
		if _, err := store.Record(ctx, in); err == nil {
			t.Fatal("recorded a generated payload with no authorization")
		} else if !strings.Contains(err.Error(), "payload_artifacts_generated_is_authorized") {
			t.Errorf("refused for the wrong reason: %v", err)
		}
	})

	t.Run("no approval", func(t *testing.T) {
		in := builtInput(eng.ID, authID, approvalID, planID)
		in.ApprovalRequestID = nil
		if _, err := store.Record(ctx, in); err == nil {
			t.Fatal("recorded a generated payload with no per-artifact approval")
		}
	})

	t.Run("no plan", func(t *testing.T) {
		in := builtInput(eng.ID, authID, approvalID, planID)
		in.PlanAttemptID = nil
		if _, err := store.Record(ctx, in); err == nil {
			t.Fatal("recorded a generated payload that was never planned")
		} else if !strings.Contains(err.Error(), "payload_artifacts_generated_was_planned") {
			t.Errorf("refused for the wrong reason: %v", err)
		}
	})
}

// A refusal needs no authorization: "refused, because none was in force" is the
// row most worth keeping, and a constraint forbidding it would erase the
// evidence of its own working.
func TestPayloadRefusalNeedsNoGates(t *testing.T) {
	t.Parallel()
	store, _, eng := seedPayloadFixture(t, "c4-refused")

	rec, err := store.Record(context.Background(), RecordPayloadInput{
		EngagementID: eng.ID, TargetAsset: "10.0.0.5",
		Payload: "windows/x64/meterpreter/reverse_tcp", Format: "exe",
		Status:         PayloadRefused,
		PolicyDecision: "authorization: this engagement cites no signed client authorization",
	})
	if err != nil {
		t.Fatalf("could not record a refusal: %v", err)
	}
	if rec.Built() {
		t.Error("a refused row reports as built")
	}
}

// Bytes and their address exist together or not at all. A row claiming to have
// produced an artifact it cannot identify is worse than one admitting it
// produced nothing.
func TestPayloadBytesAndDigestAgree(t *testing.T) {
	t.Parallel()
	store, pool, eng := seedPayloadFixture(t, "c4-bytes")
	ctx := context.Background()
	authID := seedAuthorization(t, pool, strings.Repeat("3", 64))
	approvalID := seedApproval(t, pool, eng.ID)
	planID := seedPlan(t, pool, eng.ID)

	t.Run("generated without a digest", func(t *testing.T) {
		in := builtInput(eng.ID, authID, approvalID, planID)
		in.ArtifactSHA256 = ""
		if _, err := store.Record(ctx, in); err == nil {
			t.Fatal("recorded a build with no digest")
		}
	})

	t.Run("refused but claiming a digest", func(t *testing.T) {
		in := builtInput(eng.ID, authID, approvalID, planID)
		in.Status = PayloadRefused
		if _, err := store.Record(ctx, in); err == nil {
			t.Fatal("a refused row was allowed to claim an artifact")
		}
	})
}

func TestPayloadArtifactsNilStore(t *testing.T) {
	t.Parallel()
	var s *PayloadArtifacts
	ctx := context.Background()
	if _, err := s.Record(ctx, RecordPayloadInput{}); err == nil {
		t.Error("Record on a nil store did not error")
	}
}
