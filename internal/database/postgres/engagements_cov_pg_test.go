package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestEngagementsNilGuards(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewEngagements(nil) != nil {
		t.Error("NewEngagements(nil) should be nil")
	}
	var e *Engagements
	e.SetTargets(nil)
	if _, err := e.Start(ctx, Engagement{}); err == nil {
		t.Error("Start on nil store should fail")
	}
	if _, err := e.SetOpsec(ctx, 1, "x"); err == nil {
		t.Error("SetOpsec on nil store should fail")
	}
	if _, _, err := e.OpsecFor(ctx, 1); err == nil {
		t.Error("OpsecFor on nil store should fail")
	}
	if _, err := e.Finish(ctx, 1, "", nil); err == nil {
		t.Error("Finish on nil store should fail")
	}
	if _, _, err := e.SetAuthorization(ctx, 1, 1, nil); err == nil {
		t.Error("SetAuthorization on nil store should fail")
	}
	if _, err := e.Get(ctx, 1); err == nil {
		t.Error("Get on nil store should fail")
	}
	if _, _, err := e.List(ctx, "", "", nil, 0, 0); err == nil {
		t.Error("List on nil store should fail")
	}
	if _, err := e.ListFindings(ctx, 1); err == nil {
		t.Error("ListFindings on nil store should fail")
	}
	if _, _, err := e.RecordFinding(ctx, RecordFindingInput{}); err == nil {
		t.Error("RecordFinding on nil store should fail")
	}
	if _, err := e.History(ctx, "x", 0); err == nil {
		t.Error("History on nil store should fail")
	}
	if _, err := e.LinkFindings(ctx, 1, 1, 2, "r", ""); err == nil {
		t.Error("LinkFindings on nil store should fail")
	}
	if _, err := e.ListKillChainEdges(ctx, 1); err == nil {
		t.Error("ListKillChainEdges on nil store should fail")
	}
	if got := (Engagement{}).TargetIDString(); got != "" {
		t.Errorf("TargetIDString unset = %q", got)
	}
	id := uuid.New()
	var withTarget Engagement
	withTarget.TargetID.UUID, withTarget.TargetID.Valid = id, true
	if withTarget.TargetIDString() != id.String() {
		t.Error("TargetIDString should return the uuid")
	}
}

func TestEngagementsStartValidation(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	ctx := context.Background()

	noTargets := NewEngagements(pool)
	if _, err := noTargets.Start(ctx, Engagement{Name: "n", Target: "a.example.com"}); err == nil || !strings.Contains(err.Error(), "targets dependency") {
		t.Errorf("Start without targets = %v", err)
	}

	targets := NewTargets(pool)
	store := NewEngagements(pool)
	store.SetTargets(targets)

	if _, err := store.Start(ctx, Engagement{Name: "  ", Target: "a.example.com"}); err == nil || !strings.Contains(err.Error(), "name is required") {
		t.Errorf("blank name = %v", err)
	}
	if _, err := store.Start(ctx, Engagement{Name: "n"}); err == nil || !strings.Contains(err.Error(), "target or target_id") {
		t.Errorf("no target = %v", err)
	}
	missing := Engagement{Name: "n"}
	missing.TargetID.UUID, missing.TargetID.Valid = uuid.New(), true
	if _, err := store.Start(ctx, missing); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown target_id = %v, want ErrNotFound", err)
	}
	if _, err := store.Start(ctx, Engagement{Name: "n", Target: "b.example.com", AuthorizationID: ptrInt64Covb(987654)}); err == nil || !strings.Contains(err.Error(), "insert engagement") {
		t.Errorf("bad authorization fk = %v", err)
	}

	tg, err := targets.Create(ctx, CreateTargetInput{Name: "gone", Kind: "host", PrimaryIdentifier: "gone.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	// Starting by target_id adopts the target's primary identifier.
	byID := Engagement{Name: "by-id", Target: "ignored"}
	byID.TargetID.UUID, byID.TargetID.Valid = tg.ID, true
	eng, err := store.Start(ctx, byID)
	if err != nil {
		t.Fatalf("Start by id: %v", err)
	}
	if eng.Target != "gone.example.com" || eng.TargetName != "gone" || eng.TargetIDString() != tg.ID.String() {
		t.Errorf("engagement = %+v", eng)
	}
	if eng.Status != EngagementInProgress {
		t.Errorf("status = %q", eng.Status)
	}
	planned, err := store.Start(ctx, Engagement{Name: "p", Target: "gone.example.com", Status: EngagementPlanned, Opsec: "  Quiet "})
	if err != nil || planned.Status != EngagementPlanned || planned.Opsec != "quiet" {
		t.Errorf("planned = %+v err=%v", planned, err)
	}

	if err := targets.SoftDelete(ctx, tg.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Start(ctx, byID); err == nil || !strings.Contains(err.Error(), "soft-deleted") {
		t.Errorf("soft-deleted target = %v", err)
	}
}

func ptrInt64Covb(v int64) *int64 { return &v }

func TestEngagementsLifecycle(t *testing.T) {
	t.Parallel()
	_, store, eng := covbEngagement(t, "life")
	ctx := context.Background()

	prev, err := store.SetOpsec(ctx, eng.ID, " Stealth ")
	if err != nil || prev != "" {
		t.Fatalf("SetOpsec = %q, %v", prev, err)
	}
	opsec, role, err := store.OpsecFor(ctx, eng.ID)
	if err != nil || opsec != "stealth" || role != "" {
		t.Errorf("OpsecFor = %q %q %v", opsec, role, err)
	}
	if _, err := store.SetOpsec(ctx, 424242, "x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetOpsec missing = %v", err)
	}
	if _, _, err := store.OpsecFor(ctx, 424242); !errors.Is(err, ErrNotFound) {
		t.Errorf("OpsecFor missing = %v", err)
	}

	if _, err := store.Get(ctx, 424242); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get missing = %v", err)
	}
	if _, err := store.Finish(ctx, eng.ID, "bogus", nil); err == nil || !strings.Contains(err.Error(), "invalid status") {
		t.Errorf("Finish bogus = %v", err)
	}
	if _, err := store.Finish(ctx, 424242, "complete", nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("Finish missing = %v", err)
	}
	note := "wrapped up"
	done, err := store.Finish(ctx, eng.ID, "", &note)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if done.Status != "complete" || done.FinishedAt == nil || done.Notes != note {
		t.Errorf("finished = %+v", done)
	}
	again := "second"
	done, err = store.Finish(ctx, eng.ID, "aborted", &again)
	if err != nil || done.Status != "aborted" || done.Notes != note+"\n\n"+again {
		t.Errorf("refinish = %+v err=%v", done, err)
	}

	if _, _, err := store.SetAuthorization(ctx, 424242, 1, nil); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetAuthorization missing = %v", err)
	}
	if _, _, err := store.SetAuthorization(ctx, eng.ID, 1, nil); !errors.Is(err, ErrNotInProgress) {
		t.Errorf("SetAuthorization finished = %v", err)
	}
}

func TestEngagementsSetAuthorizationUnknown(t *testing.T) {
	t.Parallel()
	_, store, eng := covbEngagement(t, "authfk")
	if _, _, err := store.SetAuthorization(context.Background(), eng.ID, 987654, nil); !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "authorization 987654") {
		t.Errorf("SetAuthorization unknown authorization = %v", err)
	}
}

func TestEngagementsListFilters(t *testing.T) {
	t.Parallel()
	_, store, a := covbEngagement(t, "list-a")
	ctx := context.Background()
	b, err := store.Start(ctx, Engagement{Name: "list-b", Target: "list-b.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Start(ctx, Engagement{Name: "list-a2", Target: "list-a.example.com"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Finish(ctx, b.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}

	all, total, err := store.List(ctx, "", "", nil, 0, 0)
	if err != nil || total != 3 || len(all) != 3 {
		t.Fatalf("List all = %d/%d %v", len(all), total, err)
	}
	byTarget, total, _ := store.List(ctx, "list-a.example.com", "", nil, 0, 0)
	if total != 2 || len(byTarget) != 2 {
		t.Errorf("by target = %d/%d", len(byTarget), total)
	}
	byStatus, total, _ := store.List(ctx, "", "complete", nil, 0, 0)
	if total != 1 || len(byStatus) != 1 || byStatus[0].ID != b.ID {
		t.Errorf("by status = %+v/%d", byStatus, total)
	}
	tid := a.TargetID.UUID
	byTID, total, _ := store.List(ctx, "", "", &tid, 0, 0)
	if total != 2 || len(byTID) != 2 {
		t.Errorf("by target id = %d/%d", len(byTID), total)
	}
	page, total, _ := store.List(ctx, "", "", nil, 1, 1)
	if total != 3 || len(page) != 1 {
		t.Errorf("page = %d/%d", len(page), total)
	}

	hist, err := store.History(ctx, "list-a.example.com", 0)
	if err != nil || len(hist) != 2 {
		t.Fatalf("History = %d %v", len(hist), err)
	}
	if hist[0].StartedAt.Before(hist[1].StartedAt) {
		t.Error("History not newest first")
	}
	hist, _ = store.History(ctx, "list-a.example.com", 1)
	if len(hist) != 1 {
		t.Errorf("History limit = %d", len(hist))
	}
}

func TestEngagementsFindingsAndEdges(t *testing.T) {
	t.Parallel()
	_, store, eng := covbEngagement(t, "edges")
	ctx := context.Background()

	base := RecordFindingInput{EngagementID: eng.ID, TargetID: eng.TargetID, Title: "t", Severity: "high", Fingerprint: "fp"}
	cases := map[string]func(*RecordFindingInput){
		"title is required":       func(in *RecordFindingInput) { in.Title = " " },
		"fingerprint is required": func(in *RecordFindingInput) { in.Fingerprint = "" },
		"target_id is required":   func(in *RecordFindingInput) { in.TargetID.Valid = false },
	}
	for want, mut := range cases {
		in := base
		mut(&in)
		if _, _, err := store.RecordFinding(ctx, in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("RecordFinding(%s) = %v", want, err)
		}
	}
	bad := base
	bad.EngagementID = 424242
	if _, _, err := store.RecordFinding(ctx, bad); err == nil || !strings.Contains(err.Error(), "insert finding") {
		t.Errorf("RecordFinding bad engagement = %v", err)
	}

	in1 := base
	in1.Evidence = map[string]any{"k": "v"}
	in1.Confirmations = []any{"c1"}
	id1, _, err := store.RecordFinding(ctx, in1)
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}
	in2 := base
	in2.Fingerprint, in2.Title, in2.CWE = "fp2", "t2", "CWE-79"
	id2, _, err := store.RecordFinding(ctx, in2)
	if err != nil {
		t.Fatal(err)
	}
	fs, err := store.ListFindings(ctx, eng.ID)
	if err != nil || len(fs) != 2 || fs[0].ID != id2 || fs[0].CWE != "CWE-79" {
		t.Errorf("ListFindings = %+v %v", fs, err)
	}

	if _, err := store.LinkFindings(ctx, eng.ID, id1, id2, "  ", ""); err == nil || !strings.Contains(err.Error(), "relation is required") {
		t.Errorf("blank relation = %v", err)
	}
	if _, err := store.LinkFindings(ctx, eng.ID, id1, 424242, "leads_to", ""); err == nil || !strings.Contains(err.Error(), "must exist") {
		t.Errorf("unknown finding = %v", err)
	}
	edgeID, err := store.LinkFindings(ctx, eng.ID, id1, id2, "leads_to", "pivot")
	if err != nil {
		t.Fatalf("LinkFindings: %v", err)
	}
	edges, err := store.ListKillChainEdges(ctx, eng.ID)
	if err != nil || len(edges) != 1 || edges[0].ID != edgeID || edges[0].Notes != "pivot" || edges[0].FromFindingID != id1 {
		t.Errorf("edges = %+v %v", edges, err)
	}
}

func TestEngagementsClosedPool(t *testing.T) {
	t.Parallel()
	pool := covbClosedPool(t)
	store := NewEngagements(pool)
	store.SetTargets(NewTargets(pool))
	ctx := context.Background()
	tid := uuid.New()

	byID := Engagement{Name: "n"}
	byID.TargetID.UUID, byID.TargetID.Valid = tid, true
	if _, err := store.Start(ctx, byID); err == nil {
		t.Error("Start by id should fail")
	}
	if _, err := store.Start(ctx, Engagement{Name: "n", Target: "a.example.com"}); err == nil {
		t.Error("Start by name should fail")
	}
	if _, err := store.SetOpsec(ctx, 1, "x"); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("SetOpsec = %v", err)
	}
	if _, _, err := store.OpsecFor(ctx, 1); err == nil {
		t.Error("OpsecFor should fail")
	}
	if _, err := store.Finish(ctx, 1, "", nil); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Finish = %v", err)
	}
	if _, _, err := store.SetAuthorization(ctx, 1, 1, nil); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("SetAuthorization = %v", err)
	}
	if _, err := store.Get(ctx, 1); err == nil || errors.Is(err, ErrNotFound) {
		t.Errorf("Get = %v", err)
	}
	if _, _, err := store.List(ctx, "", "", nil, 0, 0); err == nil {
		t.Error("List should fail")
	}
	if _, err := store.ListFindings(ctx, 1); err == nil {
		t.Error("ListFindings should fail")
	}
	if _, err := store.History(ctx, "x", 0); err == nil {
		t.Error("History should fail")
	}
	if _, err := store.LinkFindings(ctx, 1, 1, 2, "r", ""); err == nil {
		t.Error("LinkFindings should fail")
	}
	if _, err := store.ListKillChainEdges(ctx, 1); err == nil {
		t.Error("ListKillChainEdges should fail")
	}
}
