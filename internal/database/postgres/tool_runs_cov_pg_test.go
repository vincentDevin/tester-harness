package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestToolRunsNilReceiver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewToolRuns(nil) != nil {
		t.Error("NewToolRuns(nil) must return a nil store")
	}
	var s *ToolRuns
	errs := map[string]error{}
	_, errs["Record"] = s.Record(ctx, RecordToolRunInput{})
	_, errs["Get"] = s.Get(ctx, 1)
	_, errs["GetByExecutionID"] = s.GetByExecutionID(ctx, "x")
	_, errs["ListForEngagement"] = s.ListForEngagement(ctx, 1, 0)
	_, errs["LinkableRuns"] = s.LinkableRuns(ctx, LinkableRunsInput{EngagementID: 1})
	_, errs["LinkFindingToRuns"] = s.LinkFindingToRuns(ctx, 1, []int64{1})
	_, errs["ListForFinding"] = s.ListForFinding(ctx, 1)
	for name, err := range errs {
		if err == nil || !strings.Contains(err.Error(), "not configured") {
			t.Errorf("%s = %v, want not-configured error", name, err)
		}
	}
	// ReferencedEvidence on a nil store is an empty set, not an error.
	ev, err := s.ReferencedEvidence(ctx)
	if err != nil || ev == nil || len(ev) != 0 {
		t.Errorf("nil ReferencedEvidence = %v, %v, want empty set", ev, err)
	}
}

func TestToolRunsValidationAndLookups(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewToolRuns(newTestPool(t))

	if _, err := store.Record(ctx, RecordToolRunInput{ToolName: "nmap"}); err == nil || !strings.Contains(err.Error(), "engagement_id is required") {
		t.Errorf("no engagement = %v", err)
	}
	if _, err := store.Record(ctx, RecordToolRunInput{EngagementID: 1, ToolName: " "}); err == nil || !strings.Contains(err.Error(), "tool_name is required") {
		t.Errorf("blank tool = %v", err)
	}
	if _, err := store.Record(ctx, RecordToolRunInput{EngagementID: 987654, ToolName: "nmap"}); err == nil || !strings.Contains(err.Error(), "insert tool run") {
		t.Errorf("unknown engagement = %v, want wrapped FK error", err)
	}
	if _, err := store.Get(ctx, 987654); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(unknown) = %v, want ErrNotFound", err)
	}
	if _, err := store.GetByExecutionID(ctx, "no-such-exec"); !errors.Is(err, ErrNotFound) {
		t.Errorf("GetByExecutionID(unknown) = %v, want ErrNotFound", err)
	}
	if _, err := store.LinkableRuns(ctx, LinkableRunsInput{}); err == nil || !strings.Contains(err.Error(), "engagement_id is required") {
		t.Errorf("LinkableRuns without engagement = %v", err)
	}
	if n, err := store.LinkFindingToRuns(ctx, 0, []int64{1}); n != 0 || err != nil {
		t.Errorf("link with zero finding = %d, %v, want 0 nil", n, err)
	}
	if n, err := store.LinkFindingToRuns(ctx, 5, nil); n != 0 || err != nil {
		t.Errorf("link with no runs = %d, %v, want 0 nil", n, err)
	}
	ev, err := store.ReferencedEvidence(ctx)
	if err != nil || len(ev) != 0 {
		t.Errorf("empty ReferencedEvidence = %v, %v", ev, err)
	}
}

func TestToolRunsRecordLinkAndQuery(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, pool := newEngagementsStore(t)
	store := NewToolRuns(pool)
	eng, err := engs.Start(ctx, Engagement{Name: "tr", Target: "host.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	exit := 2

	full, err := store.Record(ctx, RecordToolRunInput{
		EngagementID: eng.ID, ToolName: "nmap", ExecutionID: "exec-1",
		Args:          map[string]any{"target": "192.0.2.9", "chan": make(chan int)}, // unserialisable -> {}
		StdoutAddress: "sha256:aaa", StderrAddress: " sha256:bbb ", ExitCode: &exit, DurationMS: 250,
	})
	if err != nil {
		t.Fatal(err)
	}
	bare, err := store.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "ffuf"})
	if err != nil {
		t.Fatal(err)
	}
	third, err := store.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "sqlmap", Args: map[string]any{"k": "v"}})
	if err != nil {
		t.Fatal(err)
	}

	got, err := store.Get(ctx, full)
	if err != nil {
		t.Fatal(err)
	}
	if got.ToolName != "nmap" || got.ExecutionID != "exec-1" || got.StdoutAddress != "sha256:aaa" || got.DurationMS != 250 ||
		got.ExitCode == nil || *got.ExitCode != 2 || len(got.Args) != 0 || got.FindingIDs == nil || len(got.FindingIDs) != 0 {
		t.Errorf("full run = %+v", got)
	}
	gotBare, _ := store.Get(ctx, bare)
	if gotBare.ExecutionID != "" || gotBare.StdoutAddress != "" || gotBare.ExitCode != nil {
		t.Errorf("bare run = %+v, want empty optionals", gotBare)
	}
	byExec, err := store.GetByExecutionID(ctx, "exec-1")
	if err != nil || byExec.ID != full {
		t.Errorf("GetByExecutionID = %+v, %v", byExec, err)
	}

	list, err := store.ListForEngagement(ctx, eng.ID, 0)
	if err != nil || len(list) != 3 || list[0].ID != third {
		t.Fatalf("list = %d, %v, want 3 newest-first", len(list), err)
	}
	if lim, _ := store.ListForEngagement(ctx, eng.ID, 2); len(lim) != 2 {
		t.Errorf("limited list = %d, want 2", len(lim))
	}

	ev, err := store.ReferencedEvidence(ctx)
	if err != nil || len(ev) != 2 {
		t.Fatalf("evidence = %v, %v", ev, err)
	}
	if _, ok := ev["aaa"]; !ok {
		t.Errorf("evidence = %v, want sha256: prefix and padding trimmed", ev)
	}
	if _, ok := ev["bbb"]; !ok {
		t.Errorf("evidence = %v, want padded address trimmed", ev)
	}

	// Linking is idempotent per (finding, run).
	n, err := store.LinkFindingToRuns(ctx, 41, []int64{full, bare})
	if err != nil || n != 2 {
		t.Fatalf("link = %d, %v, want 2", n, err)
	}
	if n, _ := store.LinkFindingToRuns(ctx, 41, []int64{full, bare}); n != 0 {
		t.Errorf("relink = %d, want 0", n)
	}
	if n, _ := store.LinkFindingToRuns(ctx, 42, []int64{full}); n != 1 {
		t.Errorf("second finding link = %d, want 1", n)
	}
	forFinding, err := store.ListForFinding(ctx, 41)
	if err != nil || len(forFinding) != 2 || forFinding[0].ID != bare {
		t.Errorf("ListForFinding = %+v, %v", forFinding, err)
	}
	if g, _ := store.Get(ctx, full); len(g.FindingIDs) != 2 || g.FindingIDs[0] != 41 || g.FindingIDs[1] != 42 {
		t.Errorf("finding ids = %v, want [41 42]", g.FindingIDs)
	}
	if none, err := store.ListForFinding(ctx, 999); err != nil || none == nil || len(none) != 0 {
		t.Errorf("ListForFinding(none) = %#v, %v", none, err)
	}

	// LinkableRuns: exclude tools, limit, and a since cutoff.
	ids, err := store.LinkableRuns(ctx, LinkableRunsInput{EngagementID: eng.ID, ExcludeTools: []string{"ffuf"}})
	if err != nil || len(ids) != 2 || ids[0] != third || ids[1] != full {
		t.Errorf("exclude = %v, %v", ids, err)
	}
	if ids, _ := store.LinkableRuns(ctx, LinkableRunsInput{EngagementID: eng.ID, Limit: 1}); len(ids) != 1 || ids[0] != third {
		t.Errorf("limit = %v", ids)
	}
	if ids, _ := store.LinkableRuns(ctx, LinkableRunsInput{EngagementID: eng.ID, Since: time.Now().Add(time.Hour)}); ids == nil || len(ids) != 0 {
		t.Errorf("future since = %#v, want empty non-nil", ids)
	}
	if ids, _ := store.LinkableRuns(ctx, LinkableRunsInput{EngagementID: eng.ID, Since: time.Now().Add(-time.Hour)}); len(ids) != 3 {
		t.Errorf("past since = %v, want 3", ids)
	}
}

func TestToolRunsClosedPool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := NewToolRuns(closedPoolForStoreCov(t))
	errs := map[string]error{}
	_, errs["Record"] = store.Record(ctx, RecordToolRunInput{EngagementID: 1, ToolName: "t"})
	_, errs["Get"] = store.Get(ctx, 1)
	_, errs["GetByExecutionID"] = store.GetByExecutionID(ctx, "x")
	_, errs["ListForEngagement"] = store.ListForEngagement(ctx, 1, 0)
	_, errs["ReferencedEvidence"] = store.ReferencedEvidence(ctx)
	_, errs["LinkableRuns"] = store.LinkableRuns(ctx, LinkableRunsInput{EngagementID: 1})
	_, errs["LinkFindingToRuns"] = store.LinkFindingToRuns(ctx, 1, []int64{1})
	_, errs["ListForFinding"] = store.ListForFinding(ctx, 1)
	for name, err := range errs {
		if err == nil || errors.Is(err, ErrNotFound) {
			t.Errorf("%s on closed pool = %v, want a wrapped query error", name, err)
		}
	}
}
