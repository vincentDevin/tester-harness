package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"
)

// retestFixture is a baseline engagement under an authorization valid for an
// hour, with one finding.
type retestFixture struct {
	roeFixture
	baseline Engagement
	finding  int64
	store    *RetestRuns
}

func newRetestFixture(t *testing.T, name string) retestFixture {
	t.Helper()
	ctx := context.Background()
	f := retestFixture{roeFixture: newRoEFixture(t)}
	until := time.Now().Add(time.Hour)
	auth, _, err := f.auths.Create(ctx, CreateAuthorizationInput{Title: name, ClientName: "Example Corp",
		Document: []byte(name), AttestedBy: "op", ValidUntil: &until})
	if err != nil {
		t.Fatal(err)
	}
	f.baseline = f.start(t, name, EngagementInProgress)
	if _, _, err := f.engs.SetAuthorization(ctx, f.baseline.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}
	if f.finding, _, err = f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: f.baseline.ID, TargetID: f.baseline.TargetID,
		Title: "x", Severity: "LOW", Fingerprint: "fp-" + name}); err != nil {
		t.Fatal(err)
	}
	f.store = NewRetestRuns(f.pool)
	return f
}

func (f retestFixture) open(t *testing.T) (RetestRun, RoEDocument) {
	t.Helper()
	run, draft, err := f.store.Open(context.Background(), OpenRetest{
		BaselineID: f.baseline.ID, FindingIDs: []int64{f.finding}, NeedsSecrets: []string{"PASSWORD"},
		Document: json.RawMessage(`{"scope": {"hostnames": ["agent.example.com"]}}`), Narrative: "retest", RequestedBy: "op",
	})
	if err != nil {
		t.Fatal(err)
	}
	return run, draft
}

// A retest is a planned engagement on the baseline's target, under its
// authorization, with its own RoE draft and a pending run.
func TestOpenRetest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetestFixture(t, "retest-open")
	run, draft := f.open(t)
	if run.Status != RetestPending || run.BaselineEngagementID != f.baseline.ID || run.RequestedBy != "op" ||
		!slices.Equal(run.FindingIDs, []int64{f.finding}) || !slices.Equal(run.NeedsSecrets, []string{"PASSWORD"}) {
		t.Errorf("run = %+v", run)
	}
	eng, err := f.engs.Get(ctx, run.RetestEngagementID)
	if err != nil {
		t.Fatal(err)
	}
	if eng.Status != EngagementPlanned || eng.TargetID != f.baseline.TargetID || eng.AuthorizationID == nil ||
		*eng.AuthorizationID != *mustGet(t, f.engs, f.baseline.ID).AuthorizationID || eng.Name != "Retest of retest-open" {
		t.Errorf("retest engagement = %+v", eng)
	}
	var baseline *int64
	if err := f.pool.QueryRow(ctx, `SELECT baseline_engagement_id FROM harness.engagements WHERE id = $1`, eng.ID).Scan(&baseline); err != nil || baseline == nil || *baseline != f.baseline.ID {
		t.Errorf("baseline_engagement_id = %v, %v", baseline, err)
	}
	if draft.EngagementID != eng.ID || draft.Status != RoEDraft || draft.Version != 1 || draft.DraftedBy != "op" {
		t.Errorf("draft = %+v", draft)
	}
	for _, id := range []int64{f.baseline.ID, eng.ID} {
		if runs, err := f.store.ForEngagement(ctx, id); err != nil || len(runs) != 1 || runs[0].ID != run.ID {
			t.Errorf("ForEngagement(%d) = %+v, %v, want the one run", id, runs, err)
		}
	}
	pending, err := f.store.PendingFor(ctx, eng.ID)
	if err != nil || pending.ID != run.ID {
		t.Errorf("PendingFor = %+v, %v", pending, err)
	}
	if _, err := f.store.Start(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.store.PendingFor(ctx, eng.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("PendingFor a started run = %v, want ErrNotFound", err)
	}

	for name, in := range map[string]OpenRetest{
		"a missing baseline":     {BaselineID: 1 << 40, Document: json.RawMessage(`{}`)},
		"a draft that is no RoE": {BaselineID: f.baseline.ID, Document: json.RawMessage(`{"scope": []}`)},
	} {
		if _, _, err := f.store.Open(ctx, in); err == nil {
			t.Errorf("%s was opened", name)
		}
	}
	later := OpenRetest{BaselineID: f.baseline.ID, Document: json.RawMessage(`{}`), At: time.Now().Add(2 * time.Hour)}
	if _, _, err := f.store.Open(ctx, later); !errors.Is(err, ErrRetestUnauthorized) {
		t.Errorf("a retest after the authorization expired = %v, want ErrRetestUnauthorized", err)
	}
	bare := f.start(t, "retest-bare", EngagementInProgress)
	if _, _, err := f.store.Open(ctx, OpenRetest{BaselineID: bare.ID, Document: json.RawMessage(`{}`)}); !errors.Is(err, ErrRetestUnauthorized) {
		t.Errorf("a retest of a baseline without an authorization = %v, want ErrRetestUnauthorized", err)
	}
	var runs int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM harness.engagements WHERE baseline_engagement_id IS NOT NULL`).Scan(&runs); err != nil || runs != 1 {
		t.Errorf("%d retest engagements after the refusals (%v), want the one opened", runs, err)
	}
}

func mustGet(t *testing.T, engs *Engagements, id int64) Engagement {
	t.Helper()
	e, err := engs.Get(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// A retest re-checks findings still open, confirmed or remediated; one set
// aside is not re-checked.
func TestRetestCandidates(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetestFixture(t, "retest-candidates")
	record := func(fp string) int64 {
		t.Helper()
		id, _, err := f.engs.RecordFinding(ctx, RecordFindingInput{EngagementID: f.baseline.ID, TargetID: f.baseline.TargetID, Title: fp, Severity: "LOW", Fingerprint: fp})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	move := func(id int64, to string) {
		t.Helper()
		if _, err := f.engs.Triage(ctx, id, TriageInput{To: to, ActorKind: "operator", Actor: "op"}); err != nil {
			t.Fatal(err)
		}
	}
	confirmed, fixed, dismissed := record("fp-c"), record("fp-r"), record("fp-d")
	move(confirmed, "confirmed")
	move(fixed, "remediated")
	move(dismissed, "false_positive")

	all, err := f.store.Candidates(ctx, f.baseline.ID, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []RetestCandidate{{f.finding, "open"}, {confirmed, "confirmed"}, {fixed, "remediated"}}
	if !slices.Equal(all, want) {
		t.Errorf("candidates = %v, want %v", all, want)
	}
	some, err := f.store.Candidates(ctx, f.baseline.ID, []int64{fixed, dismissed})
	if err != nil || !slices.Equal(some, []RetestCandidate{{fixed, "remediated"}}) {
		t.Errorf("candidates of two = %v, %v, want only the remediated one", some, err)
	}
	other := f.start(t, "retest-candidates-other", EngagementInProgress)
	if none, err := f.store.Candidates(ctx, other.ID, []int64{f.finding}); err != nil || len(none) != 0 {
		t.Errorf("another engagement's candidates = %v, %v", none, err)
	}
}

// A run moves pending → running → finished once each; one cut short is
// interrupted at start-up; a result is replaced, never duplicated.
func TestRetestRuns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	f := newRetestFixture(t, "retest-runs")
	store, fid := f.store, f.finding
	run, _ := f.open(t)

	if _, err := store.Finish(ctx, run.ID); err == nil {
		t.Error("a pending run finished without running")
	}
	var err error
	if run, err = store.Start(ctx, run.ID); err != nil || run.Status != RetestRunning || run.StartedAt == nil {
		t.Fatalf("start = %+v, %v", run, err)
	}
	if _, err := store.Start(ctx, run.ID); !errors.Is(err, ErrRetestNotPending) {
		t.Errorf("a second start = %v, want ErrRetestNotPending", err)
	}

	if err := store.Record(ctx, RetestResult{RunID: run.ID, FindingID: fid, Outcome: RetestOutcomeFixed}); err == nil {
		t.Error("fixed was recorded for a target that never answered")
	}
	if err := store.Record(ctx, RetestResult{RunID: run.ID, FindingID: fid, Outcome: "probably_fine", Answered: true}); err == nil {
		t.Error("an unknown outcome was recorded")
	}
	if err := store.Record(ctx, RetestResult{RunID: run.ID, FindingID: fid, Outcome: RetestOutcomeInconclusive, Detail: "first"}); err != nil {
		t.Fatal(err)
	}
	proof := json.RawMessage(`{"held": false}`)
	if err := store.Record(ctx, RetestResult{RunID: run.ID, FindingID: fid, Outcome: RetestOutcomeFixed, Answered: true,
		Detail: "second", Proof: proof, ExecutionIDs: []string{"e-1", "e-2"}}); err != nil {
		t.Fatal(err)
	}
	results, err := store.Results(ctx, run.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("results = %d, want the one finding's latest", len(results))
	}
	got := results[0]
	if got.Outcome != RetestOutcomeFixed || !got.Answered || got.Detail != "second" || string(got.Proof) != `{"held": false}` ||
		len(got.ExecutionIDs) != 2 || got.CheckedAt.IsZero() {
		t.Errorf("result = %+v (%s)", got, got.Proof)
	}

	if run, err = store.Finish(ctx, run.ID); err != nil || run.Status != RetestFinished || run.FinishedAt == nil {
		t.Fatalf("finish = %+v, %v", run, err)
	}
	if _, err := store.Finish(ctx, run.ID); err == nil {
		t.Error("a finished run finished again")
	}

	cut, _ := f.open(t)
	if _, err := store.Start(ctx, cut.ID); err != nil {
		t.Fatal(err)
	}
	if n, err := store.Interrupt(ctx); err != nil || n != 1 {
		t.Errorf("interrupt = %d, %v, want the one running run", n, err)
	}
	if cut, err = store.Get(ctx, cut.ID); err != nil || cut.Status != RetestInterrupted || cut.FinishedAt == nil {
		t.Errorf("an interrupted run = %+v, %v", cut, err)
	}
	if again, err := store.Get(ctx, run.ID); err != nil || again.Status != RetestFinished {
		t.Errorf("a finished run after interrupt = %+v, %v", again, err)
	}
	if _, err := store.Get(ctx, 1<<40); !errors.Is(err, ErrNotFound) {
		t.Errorf("a missing run = %v, want ErrNotFound", err)
	}
	if results, err := store.Results(ctx, cut.ID); err != nil || len(results) != 0 {
		t.Errorf("a run without results = %v, %v", results, err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO harness.retest_runs (baseline_engagement_id, retest_engagement_id) VALUES ($1, $1)`, f.baseline.ID); err == nil {
		t.Error("a run that retests an engagement inside itself was stored")
	}

	var none *RetestRuns
	if _, _, err := none.Open(ctx, OpenRetest{}); err == nil {
		t.Error("a nil store opened")
	}
	if _, err := none.ForEngagement(ctx, 1); err == nil {
		t.Error("a nil store listed runs")
	}
	if _, err := none.Candidates(ctx, 1, nil); err == nil {
		t.Error("a nil store listed candidates")
	}
	if _, err := none.PendingFor(ctx, 1); err == nil {
		t.Error("a nil store read a pending run")
	}
	if _, err := none.Get(ctx, 1); err == nil {
		t.Error("a nil store read")
	}
	if _, err := none.Start(ctx, 1); err == nil {
		t.Error("a nil store started")
	}
	if _, err := none.Interrupt(ctx); err == nil {
		t.Error("a nil store interrupted")
	}
	if err := none.Record(ctx, RetestResult{}); err == nil {
		t.Error("a nil store recorded")
	}
	if _, err := none.Results(ctx, 1); err == nil {
		t.Error("a nil store listed")
	}
	if NewRetestRuns(nil) != nil {
		t.Error("a store without a pool")
	}
}
