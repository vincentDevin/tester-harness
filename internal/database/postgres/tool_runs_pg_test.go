package postgres

import (
	"context"
	"errors"
	"testing"
	"time"
)

func seedToolRunEngagement(t *testing.T, name string) (*ToolRuns, Engagement) {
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
	return NewToolRuns(pool), e
}

func TestRecordAndReadToolRun(t *testing.T) {
	t.Parallel()
	runs, eng := seedToolRunEngagement(t, "a2-record")
	ctx := context.Background()

	exit := 0
	id, err := runs.Record(ctx, RecordToolRunInput{
		EngagementID:  eng.ID,
		ToolName:      "nmap",
		Args:          map[string]any{"target": "10.0.0.42", "ports": "1-1024"},
		StdoutAddress: "sha256:" + testDigest("a"),
		ExitCode:      &exit,
		DurationMS:    1234,
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}

	got, err := runs.Get(ctx, id)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.ToolName != "nmap" || got.EngagementID != eng.ID || got.DurationMS != 1234 {
		t.Fatalf("got %+v, want the recorded run", got)
	}
	if got.Args["target"] != "10.0.0.42" {
		t.Errorf("args did not round-trip: %v", got.Args)
	}
	if got.ExitCode == nil || *got.ExitCode != 0 {
		t.Errorf("exit_code = %v, want 0", got.ExitCode)
	}
	// Non-nil empty slice, so a run with no findings serializes as [] not null.
	if got.FindingIDs == nil || len(got.FindingIDs) != 0 {
		t.Errorf("finding_ids = %v, want an empty slice", got.FindingIDs)
	}
	if got.StderrAddress != "" {
		t.Errorf("stderr_path = %q, want empty (the executor combines streams)", got.StderrAddress)
	}
}

func TestGetToolRunByExecutionID(t *testing.T) {
	t.Parallel()
	runs, eng := seedToolRunEngagement(t, "k3-exec-id")
	ctx := context.Background()

	const execID = "550e8400-e29b-41d4-a716-446655440000"
	id, err := runs.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "nmap", ExecutionID: execID})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	got, err := runs.GetByExecutionID(ctx, execID)
	if err != nil || got.ID != id || got.ExecutionID != execID {
		t.Fatalf("GetByExecutionID = %+v, %v; want run %d", got, err, id)
	}
	if _, err := runs.GetByExecutionID(ctx, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown execution: err = %v, want ErrNotFound", err)
	}
	if _, err := runs.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "nmap", ExecutionID: execID}); err == nil {
		t.Error("a second run for the same execution: want a unique-violation error")
	}
}

// A run with no engagement cannot be cited by a finding, so it is refused
// rather than stored as orphaned noise.
func TestRecordToolRunRequiresEngagement(t *testing.T) {
	t.Parallel()
	runs, _ := seedToolRunEngagement(t, "a2-noeng")
	if _, err := runs.Record(context.Background(), RecordToolRunInput{ToolName: "nmap"}); err == nil {
		t.Fatal("Record accepted a tool run with no engagement")
	}
	runs2, eng := seedToolRunEngagement(t, "a2-notool")
	if _, err := runs2.Record(context.Background(), RecordToolRunInput{EngagementID: eng.ID}); err == nil {
		t.Fatal("Record accepted a tool run with no tool name")
	}
}

func TestListToolRunsForEngagement(t *testing.T) {
	t.Parallel()
	runs, eng := seedToolRunEngagement(t, "a2-list")
	ctx := context.Background()

	for _, tool := range []string{"nmap", "nuclei", "ffuf"} {
		if _, err := runs.Record(ctx, RecordToolRunInput{
			EngagementID: eng.ID, ToolName: tool, Args: map[string]any{},
		}); err != nil {
			t.Fatalf("record %s: %v", tool, err)
		}
	}

	all, err := runs.ListForEngagement(ctx, eng.ID, 0)
	if err != nil {
		t.Fatalf("ListForEngagement: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("got %d runs, want 3", len(all))
	}
	// Newest first.
	if all[0].ToolName != "ffuf" {
		t.Errorf("first run = %s, want the newest (ffuf)", all[0].ToolName)
	}

	capped, err := runs.ListForEngagement(ctx, eng.ID, 2)
	if err != nil {
		t.Fatalf("ListForEngagement(limit): %v", err)
	}
	if len(capped) != 2 {
		t.Fatalf("limited list returned %d, want 2", len(capped))
	}

	empty, err := runs.ListForEngagement(ctx, eng.ID+9999, 0)
	if err != nil {
		t.Fatalf("ListForEngagement(missing): %v", err)
	}
	if empty == nil || len(empty) != 0 {
		t.Errorf("missing engagement returned %v, want an empty slice", empty)
	}
}

// ReferencedEvidence is the retention keep-list. If it under-reports, the
// pruner deletes evidence a stored run still cites and leaves a dangling
// reference behind.
func TestReferencedEvidenceCoversBothStreams(t *testing.T) {
	t.Parallel()
	runs, eng := seedToolRunEngagement(t, "a2-referenced")
	ctx := context.Background()

	outDigest := testDigest("stdout")
	errDigest := testDigest("stderr")
	if _, err := runs.Record(ctx, RecordToolRunInput{
		EngagementID: eng.ID, ToolName: "nmap",
		StdoutAddress: "sha256:" + outDigest,
		StderrAddress: "sha256:" + errDigest,
	}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	// A run with no output must not contribute a phantom entry.
	if _, err := runs.Record(ctx, RecordToolRunInput{EngagementID: eng.ID, ToolName: "whoami"}); err != nil {
		t.Fatalf("Record(no output): %v", err)
	}

	referenced, err := runs.ReferencedEvidence(ctx)
	if err != nil {
		t.Fatalf("ReferencedEvidence: %v", err)
	}
	if _, ok := referenced[outDigest]; !ok {
		t.Error("stdout digest missing from the keep-list")
	}
	if _, ok := referenced[errDigest]; !ok {
		t.Error("stderr digest missing from the keep-list")
	}
	if len(referenced) != 2 {
		t.Fatalf("keep-list has %d entries, want 2", len(referenced))
	}
	// Bare digests, because the pruner matches against blob filenames.
	for sha := range referenced {
		if len(sha) != 64 {
			t.Errorf("keep-list entry %q is not a bare digest", sha)
		}
	}
}

// testDigest builds a deterministic 64-char hex string for tests that only need
// a well-formed address.
func testDigest(seed string) string {
	const hexDigits = "0123456789abcdef"
	out := make([]byte, 64)
	for i := range out {
		out[i] = hexDigits[(int(seed[i%len(seed)])+i)%16]
	}
	return string(out)
}

// TestLinkableRunsExcludesControlPlaneAndBounds covers the A3 selection rule:
// bounded, newest-first, and never including the agent's own bookkeeping.
func TestLinkableRunsExcludesControlPlaneAndBounds(t *testing.T) {
	t.Parallel()
	runs, eng := seedToolRunEngagement(t, "a3-linkable")
	ctx := context.Background()

	// Interleave evidence-producing tools with control-plane calls.
	for _, tool := range []string{"nmap", "start_engagement", "nuclei", "add_objective", "ffuf", "record_vulnerability"} {
		if _, err := runs.Record(ctx, RecordToolRunInput{
			EngagementID: eng.ID, ToolName: tool, Args: map[string]any{},
		}); err != nil {
			t.Fatalf("record %s: %v", tool, err)
		}
	}

	exclude := []string{"start_engagement", "add_objective", "record_vulnerability"}
	ids, err := runs.LinkableRuns(ctx, LinkableRunsInput{
		EngagementID: eng.ID, Limit: 10, ExcludeTools: exclude,
	})
	if err != nil {
		t.Fatalf("LinkableRuns: %v", err)
	}
	if len(ids) != 3 {
		t.Fatalf("got %d candidates, want the 3 evidence-producing runs", len(ids))
	}
	for _, id := range ids {
		r, err := runs.Get(ctx, id)
		if err != nil {
			t.Fatalf("Get(%d): %v", id, err)
		}
		for _, bad := range exclude {
			if r.ToolName == bad {
				t.Errorf("control-plane tool %q was offered as evidence", bad)
			}
		}
	}

	// Bounded: the limit is respected, newest first.
	capped, err := runs.LinkableRuns(ctx, LinkableRunsInput{
		EngagementID: eng.ID, Limit: 2, ExcludeTools: exclude,
	})
	if err != nil {
		t.Fatalf("LinkableRuns(limit): %v", err)
	}
	if len(capped) != 2 {
		t.Fatalf("limit returned %d, want 2", len(capped))
	}
	newest, err := runs.Get(ctx, capped[0])
	if err != nil {
		t.Fatalf("Get newest: %v", err)
	}
	if newest.ToolName != "ffuf" {
		t.Errorf("newest candidate = %s, want ffuf", newest.ToolName)
	}

	// The lookback window excludes older work.
	none, err := runs.LinkableRuns(ctx, LinkableRunsInput{
		EngagementID: eng.ID, Limit: 10, Since: time.Now().Add(time.Hour), ExcludeTools: exclude,
	})
	if err != nil {
		t.Fatalf("LinkableRuns(since): %v", err)
	}
	if len(none) != 0 {
		t.Errorf("a future lookback returned %d candidates, want 0", len(none))
	}

}

// Candidates never cross engagement boundaries: evidence for one engagement
// must not be drawn from another's work.
func TestLinkableRunsAreEngagementScoped(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	engStore := NewEngagements(pool)
	engStore.SetTargets(NewTargets(pool))
	runs := NewToolRuns(pool)
	ctx := context.Background()

	first, err := engStore.Start(ctx, Engagement{Name: "a3-scope-a", Target: "a.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start first: %v", err)
	}
	second, err := engStore.Start(ctx, Engagement{Name: "a3-scope-b", Target: "b.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start second: %v", err)
	}
	if first.ID == second.ID {
		t.Fatal("fixture produced one engagement, not two")
	}

	if _, err := runs.Record(ctx, RecordToolRunInput{EngagementID: first.ID, ToolName: "nmap"}); err != nil {
		t.Fatalf("record first: %v", err)
	}
	if _, err := runs.Record(ctx, RecordToolRunInput{EngagementID: second.ID, ToolName: "nuclei"}); err != nil {
		t.Fatalf("record second: %v", err)
	}

	ids, err := runs.LinkableRuns(ctx, LinkableRunsInput{EngagementID: first.ID, Limit: 10})
	if err != nil {
		t.Fatalf("LinkableRuns: %v", err)
	}
	if len(ids) != 1 {
		t.Fatalf("got %d candidates for the first engagement, want only its own run", len(ids))
	}
	got, err := runs.Get(ctx, ids[0])
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.EngagementID != first.ID {
		t.Errorf("candidate belongs to engagement %d, want %d", got.EngagementID, first.ID)
	}
}

// The whole point of A3: a finding ends up with an evidence chain nobody
// assembled by hand, and re-linking is idempotent.
func TestLinkFindingToRunsBuildsTheChain(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	engStore := NewEngagements(pool)
	engStore.SetTargets(NewTargets(pool))
	runs := NewToolRuns(pool)
	ctx := context.Background()

	eng, err := engStore.Start(ctx, Engagement{Name: "a3-chain", Target: "chain.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}

	var runIDs []int64
	for _, tool := range []string{"nmap", "nuclei"} {
		id, err := runs.Record(ctx, RecordToolRunInput{
			EngagementID: eng.ID, ToolName: tool,
			StdoutAddress: "sha256:" + testDigest(tool),
		})
		if err != nil {
			t.Fatalf("record %s: %v", tool, err)
		}
		runIDs = append(runIDs, id)
	}

	findingID, _, err := engStore.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Exposed admin panel", Severity: "HIGH", Fingerprint: "fp-a3-chain",
	})
	if err != nil {
		t.Fatalf("RecordFinding: %v", err)
	}

	n, err := runs.LinkFindingToRuns(ctx, findingID, runIDs)
	if err != nil {
		t.Fatalf("LinkFindingToRuns: %v", err)
	}
	if n != 2 {
		t.Fatalf("linked %d runs, want 2", n)
	}

	// Idempotent: re-linking changes nothing.
	again, err := runs.LinkFindingToRuns(ctx, findingID, runIDs)
	if err != nil {
		t.Fatalf("LinkFindingToRuns (repeat): %v", err)
	}
	if again != 0 {
		t.Errorf("re-linking touched %d rows, want 0", again)
	}

	// Read the chain back from the finding end.
	chain, err := runs.ListForFinding(ctx, findingID)
	if err != nil {
		t.Fatalf("ListForFinding: %v", err)
	}
	if len(chain) != 2 {
		t.Fatalf("chain has %d runs, want 2", len(chain))
	}
	for _, r := range chain {
		if len(r.FindingIDs) != 1 || r.FindingIDs[0] != findingID {
			t.Errorf("run %d finding_ids = %v, want [%d]", r.ID, r.FindingIDs, findingID)
		}
		if r.StdoutAddress == "" {
			t.Errorf("run %d in the chain has no stored evidence address", r.ID)
		}
	}

	// A run can support more than one finding: a single scan legitimately
	// reveals two issues, and the second must not come up empty.
	second, _, err := engStore.RecordFinding(ctx, RecordFindingInput{
		EngagementID: eng.ID, TargetID: eng.TargetID,
		Title: "Directory listing", Severity: "LOW", Fingerprint: "fp-a3-chain-2",
	})
	if err != nil {
		t.Fatalf("RecordFinding second: %v", err)
	}
	if n, err = runs.LinkFindingToRuns(ctx, second, runIDs); err != nil || n != 2 {
		t.Fatalf("LinkFindingToRuns(second) = (%d, %v), want (2, nil)", n, err)
	}
	shared, err := runs.Get(ctx, runIDs[0])
	if err != nil {
		t.Fatalf("Get shared run: %v", err)
	}
	if len(shared.FindingIDs) != 2 {
		t.Fatalf("shared run cites %v, want both findings", shared.FindingIDs)
	}

	// An empty link set is a no-op, not an error.
	if n, err := runs.LinkFindingToRuns(ctx, findingID, nil); err != nil || n != 0 {
		t.Fatalf("LinkFindingToRuns(nil) = (%d, %v), want (0, nil)", n, err)
	}
	// A finding with no evidence reads as an empty chain, not null.
	orphan, err := runs.ListForFinding(ctx, 999999)
	if err != nil {
		t.Fatalf("ListForFinding(orphan): %v", err)
	}
	if orphan == nil || len(orphan) != 0 {
		t.Errorf("orphan chain = %v, want an empty slice", orphan)
	}
}

// A tool-run observation must carry the target asset, so the SIEM and manual
// detection sources can resolve the agent for that host. Without it they
// return "unknown" (no resolvable host) for every tool-run observation,
// regardless of what the SIEM actually saw (regression: #231 live validation).
func TestToolRunObservationCarriesAsset(t *testing.T) {
	t.Parallel()
	runs, eng := seedToolRunEngagement(t, "a2-obs-asset")
	ctx := context.Background()

	id, err := runs.Record(ctx, RecordToolRunInput{
		EngagementID: eng.ID,
		ToolName:     "nmap", // mapped to ATT&CK techniques by toolmap, so an observation is recorded
		Asset:        "http://10.0.0.42:8080",
		ExecutionID:  "exec-asset-1",
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}

	obs, err := NewTechniqueObservations(runs.pool).ByRef(ctx, ObservationKindToolRun, id)
	if err != nil {
		t.Fatalf("ByRef tool-run observation: %v", err)
	}
	if obs.Asset != "http://10.0.0.42:8080" {
		t.Fatalf("tool-run observation asset = %q, want the run's target", obs.Asset)
	}
}
