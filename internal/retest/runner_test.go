package retest

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/findings"
	"tester-harness/internal/proof"
	"tester-harness/internal/toolapi"
)

type stubRecipes struct {
	recipes map[int64]Recipe
	raw     map[int64]string
	err     error
}

func (s stubRecipes) Get(_ context.Context, id int64) (pgdb.RetestRecipe, bool, error) {
	if s.err != nil {
		return pgdb.RetestRecipe{}, false, s.err
	}
	if raw, ok := s.raw[id]; ok {
		return pgdb.RetestRecipe{FindingID: id, Recipe: json.RawMessage(raw)}, true, nil
	}
	r, ok := s.recipes[id]
	if !ok {
		return pgdb.RetestRecipe{}, false, nil
	}
	b, err := json.Marshal(r)
	return pgdb.RetestRecipe{FindingID: id, Recipe: b}, true, err
}

type stubRuns struct {
	startErr, recordErr, finishErr error
	started, finished              []int64
	results                        []pgdb.RetestResult
}

func (s *stubRuns) Start(_ context.Context, id int64) (pgdb.RetestRun, error) {
	s.started = append(s.started, id)
	return pgdb.RetestRun{ID: id}, s.startErr
}

func (s *stubRuns) Record(_ context.Context, res pgdb.RetestResult) error {
	if s.recordErr != nil {
		return s.recordErr
	}
	s.results = append(s.results, res)
	return nil
}

func (s *stubRuns) Finish(_ context.Context, id int64) (pgdb.RetestRun, error) {
	s.finished = append(s.finished, id)
	return pgdb.RetestRun{ID: id}, s.finishErr
}

type triaged struct {
	findingID int64
	in        pgdb.TriageInput
}

type stubFindings struct {
	err   error
	moved []triaged
}

func (s *stubFindings) Triage(_ context.Context, id int64, in pgdb.TriageInput) (pgdb.FindingEvent, error) {
	s.moved = append(s.moved, triaged{id, in})
	return pgdb.FindingEvent{FindingID: id, FromStatus: "was", ToStatus: in.To}, s.err
}

// reply is a tool's scripted answer: its output, an execution id, and the
// rule it was refused by, if any.
type reply struct {
	out    string
	id     string
	isErr  bool
	err    error
	refuse string
}

type call struct {
	tool string
	args map[string]any
}

func scripted(replies map[string]reply, calls *[]call) Caller {
	return func(ctx context.Context, tool string, args map[string]any) (*toolapi.ToolResult, string, error) {
		*calls = append(*calls, call{tool, args})
		r := replies[tool]
		if r.refuse != "" {
			execgate.NoteRefusal(ctx, r.refuse)
		}
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: r.out}}, IsError: r.isErr}, r.id, r.err
	}
}

const (
	portOpen   = "6379/tcp open  redis"
	portClosed = "6379/tcp filtered redis"
	vulnerable = "redis_version:7.4.8"
	locked     = "NOAUTH Authentication required"
)

func TestRunOutcomes(t *testing.T) {
	withSecret := validRecipe()
	withSecret.NeedsSecrets = []string{"password"}

	cases := []struct {
		name     string
		recipes  stubRecipes
		status   string
		replies  map[string]reply
		outcome  string
		answered bool
		detail   string
		moveTo   string
		calls    int
	}{
		{
			name:     "fixed: the target answered and the predicate no longer holds",
			replies:  map[string]reply{"nmap": {out: portOpen, id: "e-1"}, "redis-cli": {out: locked, id: "e-2"}},
			outcome:  pgdb.RetestOutcomeFixed,
			answered: true,
			moveTo:   findings.Remediated,
			calls:    2,
		},
		{
			name:     "still vulnerable: the predicate holds again",
			replies:  map[string]reply{"nmap": {out: portOpen}, "redis-cli": {out: vulnerable}},
			outcome:  pgdb.RetestOutcomeStillVulnerable,
			answered: true,
			calls:    2,
		},
		{
			name:     "regressed: a remediated finding holds again",
			status:   findings.Remediated,
			replies:  map[string]reply{"nmap": {out: portOpen}, "redis-cli": {out: vulnerable}},
			outcome:  pgdb.RetestOutcomeRegressed,
			answered: true,
			detail:   "the fix no longer holds",
			moveTo:   findings.Confirmed,
			calls:    2,
		},
		{
			name:    "a target that is down is not fixed",
			replies: map[string]reply{"nmap": {out: portClosed}, "redis-cli": {out: "Could not connect"}},
			outcome: pgdb.RetestOutcomeInconclusive,
			detail:  "did not answer",
			calls:   2,
		},
		{
			name:     "a step that errors proves nothing",
			replies:  map[string]reply{"nmap": {out: portOpen}, "redis-cli": {out: "timed out", isErr: true}},
			outcome:  pgdb.RetestOutcomeInconclusive,
			answered: true,
			detail:   "a step failed",
			calls:    2,
		},
		{
			name:     "a step that could not be called proves nothing",
			replies:  map[string]reply{"nmap": {out: portOpen}, "redis-cli": {err: errors.New("tool not registered")}},
			outcome:  pgdb.RetestOutcomeInconclusive,
			answered: true,
			detail:   "a step failed",
			calls:    2,
		},
		{
			name:    "a refused answered check stops the check",
			replies: map[string]reply{"nmap": {refuse: execgate.RuleLocalTransport, isErr: true}},
			outcome: pgdb.RetestOutcomeRefused,
			detail:  "the answered check was refused: " + execgate.RuleLocalTransport,
			calls:   1,
		},
		{
			name:     "an expired approval is a refusal, not a fix",
			replies:  map[string]reply{"nmap": {out: portOpen}, "redis-cli": {refuse: execgate.RuleApprovalExpired, isErr: true}},
			outcome:  pgdb.RetestOutcomeRefused,
			answered: true,
			detail:   "the check was refused: " + execgate.RuleApprovalExpired,
			calls:    2,
		},
		{
			name:    "a recipe needing a secret the retest was not given",
			recipes: stubRecipes{recipes: map[int64]Recipe{1: withSecret}},
			outcome: pgdb.RetestOutcomeInconclusive,
			detail:  "not given password",
		},
		{
			name:    "a finding without a recipe",
			recipes: stubRecipes{recipes: map[int64]Recipe{}},
			outcome: pgdb.RetestOutcomeNotRetestable,
			detail:  "no recipe",
		},
		{
			name:    "a recipe that no longer parses",
			recipes: stubRecipes{raw: map[int64]string{1: `{"steps": []}`}},
			outcome: pgdb.RetestOutcomeNotRetestable,
			detail:  "does not hold",
		},
		{
			name:    "a recipe that could not be read",
			recipes: stubRecipes{err: errors.New("connection reset")},
			outcome: pgdb.RetestOutcomeNotRetestable,
			detail:  "connection reset",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			recipes := tc.recipes
			if recipes.recipes == nil && recipes.raw == nil && recipes.err == nil {
				recipes = stubRecipes{recipes: map[int64]Recipe{1: validRecipe()}}
			}
			status := tc.status
			if status == "" {
				status = findings.Open
			}
			var calls []call
			runs, fs := &stubRuns{}, &stubFindings{}
			r := Runner{Call: scripted(tc.replies, &calls), Recipes: recipes, Runs: runs, Findings: fs, Log: zap.NewNop()}
			if err := r.Run(context.Background(), 7, 3, []Finding{{ID: 1, Status: status}}, nil); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(runs.results) != 1 {
				t.Fatalf("results = %d, want 1", len(runs.results))
			}
			got := runs.results[0]
			if got.RunID != 7 || got.FindingID != 1 {
				t.Errorf("result keyed (%d, %d), want (7, 1)", got.RunID, got.FindingID)
			}
			if got.Outcome != tc.outcome || got.Answered != tc.answered {
				t.Errorf("outcome %q answered %v, want %q %v (%s)", got.Outcome, got.Answered, tc.outcome, tc.answered, got.Detail)
			}
			if !strings.Contains(got.Detail, tc.detail) {
				t.Errorf("detail %q, want it to mention %q", got.Detail, tc.detail)
			}
			if got.Outcome == pgdb.RetestOutcomeFixed && !got.Answered {
				t.Error("fixed without an answer")
			}
			if len(calls) != tc.calls {
				t.Errorf("calls = %d, want %d", len(calls), tc.calls)
			}
			switch {
			case tc.moveTo == "" && len(fs.moved) != 0:
				t.Errorf("finding moved to %q, want it left alone", fs.moved[0].in.To)
			case tc.moveTo != "":
				if len(fs.moved) != 1 {
					t.Fatalf("moves = %d, want 1", len(fs.moved))
				}
				in := fs.moved[0].in
				if in.To != tc.moveTo || in.ActorKind != findings.ActorRetest || in.Actor != "retest:7" || in.EngagementID != 3 {
					t.Errorf("triage %+v, want to %q by retest:7 in engagement 3", in, tc.moveTo)
				}
			}
			if len(runs.started) != 1 || len(runs.finished) != 1 {
				t.Errorf("started %v finished %v, want the run started and finished once", runs.started, runs.finished)
			}
		})
	}
}

func TestRunKeepsEvidenceOfAFix(t *testing.T) {
	var calls []call
	runs := &stubRuns{}
	r := Runner{
		Call:     scripted(map[string]reply{"nmap": {out: portOpen, id: "e-1"}, "redis-cli": {out: locked, id: "e-2"}}, &calls),
		Recipes:  stubRecipes{recipes: map[int64]Recipe{1: validRecipe()}},
		Runs:     runs,
		Findings: &stubFindings{},
	}
	if err := r.Run(context.Background(), 1, 2, []Finding{{ID: 1, Status: findings.Confirmed}}, nil); err != nil {
		t.Fatal(err)
	}
	got := runs.results[0]
	if !reflect.DeepEqual(got.ExecutionIDs, []string{"e-1", "e-2"}) {
		t.Errorf("execution ids %v, want the answered check's then the step's", got.ExecutionIDs)
	}
	var pr proof.Result
	if err := json.Unmarshal(got.Proof, &pr); err != nil || pr.Held {
		t.Errorf("proof %s (%v), want a predicate that did not hold", got.Proof, err)
	}
}

func TestRunReRunsExploitsLast(t *testing.T) {
	exploit := validRecipe()
	exploit.Steps = []Step{{Tool: exploitTool, Args: map[string]any{"technique": "auxiliary/scanner/redis/redis_login", "target": "198.51.100.10"}}}
	var calls []call
	runs := &stubRuns{}
	r := Runner{
		Call:     scripted(map[string]reply{"nmap": {out: portOpen}}, &calls),
		Recipes:  stubRecipes{recipes: map[int64]Recipe{1: exploit, 2: validRecipe(), 3: validRecipe()}},
		Runs:     runs,
		Findings: &stubFindings{},
	}
	list := []Finding{{ID: 1, Status: findings.Open}, {ID: 2, Status: findings.Open}, {ID: 4, Status: findings.Open}, {ID: 3, Status: findings.Open}}
	if err := r.Run(context.Background(), 1, 2, list, nil); err != nil {
		t.Fatal(err)
	}
	var order []int64
	for _, res := range runs.results {
		order = append(order, res.FindingID)
	}
	if want := []int64{2, 4, 3, 1}; !reflect.DeepEqual(order, want) {
		t.Errorf("checked %v, want %v: the exploit last, the rest as given", order, want)
	}
	if last := calls[len(calls)-1]; last.tool != exploitTool {
		t.Errorf("last call %q, want the exploit", last.tool)
	}
}

func TestRunGivesStepsTheirSecrets(t *testing.T) {
	recipe := validRecipe()
	recipe.Steps[0].Args["password"] = "***"
	recipe.NeedsSecrets = []string{"password"}
	var calls []call
	r := Runner{
		Call:     scripted(map[string]reply{"nmap": {out: portOpen}, "redis-cli": {out: locked}}, &calls),
		Recipes:  stubRecipes{recipes: map[int64]Recipe{1: recipe}},
		Runs:     &stubRuns{},
		Findings: &stubFindings{},
	}
	if err := r.Run(context.Background(), 1, 2, []Finding{{ID: 1, Status: findings.Open}}, map[string]string{"password": "s3cret"}); err != nil {
		t.Fatal(err)
	}
	if got := calls[1].args["password"]; got != "s3cret" {
		t.Errorf("redis-cli password = %v, want the secret the retest was given", got)
	}
	if _, ok := calls[0].args["password"]; ok {
		t.Error("the answered check was given an argument it does not take")
	}
}

func TestRunStopsOnStoreErrors(t *testing.T) {
	boom := errors.New("boom")
	list := []Finding{{ID: 1, Status: findings.Open}}
	newRunner := func(runs *stubRuns, calls *[]call) Runner {
		return Runner{
			Call:     scripted(map[string]reply{"nmap": {out: portOpen}, "redis-cli": {out: locked}}, calls),
			Recipes:  stubRecipes{recipes: map[int64]Recipe{1: validRecipe()}},
			Runs:     runs,
			Findings: &stubFindings{err: boom},
			Log:      zap.NewNop(),
		}
	}

	var calls []call
	r := newRunner(&stubRuns{startErr: pgdb.ErrRetestNotPending}, &calls)
	if err := r.Run(context.Background(), 1, 2, list, nil); !errors.Is(err, pgdb.ErrRetestNotPending) {
		t.Errorf("a run that cannot start: %v, want ErrRetestNotPending", err)
	}
	if len(calls) != 0 {
		t.Errorf("a run that never started made %d calls", len(calls))
	}

	runs := &stubRuns{recordErr: boom}
	r = newRunner(runs, &calls)
	if err := r.Run(context.Background(), 1, 2, list, nil); !errors.Is(err, boom) {
		t.Errorf("a result that cannot be kept: %v, want boom", err)
	}
	if len(runs.finished) != 0 {
		t.Error("a run whose result was lost was marked finished")
	}

	runs = &stubRuns{finishErr: boom}
	r = newRunner(runs, &calls)
	if err := r.Run(context.Background(), 1, 2, list, nil); !errors.Is(err, boom) {
		t.Errorf("a run that cannot finish: %v, want boom", err)
	}
	if len(runs.results) != 1 {
		t.Error("a triage that failed lost the result")
	}
}

func TestWithSecrets(t *testing.T) {
	args := map[string]any{
		"target":   "198.51.100.10",
		"password": "***",
		"options":  map[string]any{"PASSWORD": "***", "RPORT": 6379.0},
	}
	got := withSecrets(args, map[string]string{"password": "a", "PASSWORD": "b", "unused": "c"})
	want := map[string]any{
		"target":   "198.51.100.10",
		"password": "a",
		"options":  map[string]any{"PASSWORD": "b", "RPORT": 6379.0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("withSecrets = %v, want %v", got, want)
	}
	if args["password"] != "***" || args["options"].(map[string]any)["PASSWORD"] != "***" {
		t.Error("withSecrets changed the stored recipe's arguments")
	}
}

func TestInSandbox(t *testing.T) {
	steps := []Step{
		{Tool: exploitTool, Args: map[string]any{"technique": "exploit/a"}},
		{Tool: exploitTool, Args: map[string]any{"technique": "exploit/b", "sandbox": "chosen"}},
		{Tool: exploitTool},
		{Tool: "nmap", Args: map[string]any{"target": "198.51.100.10"}},
	}
	got := inSandbox(steps, "kali")
	want := []any{"kali", "chosen", "kali", nil}
	for i, w := range want {
		if g := got[i].Args["sandbox"]; g != w {
			t.Errorf("step %d sandbox = %v, want %v", i, g, w)
		}
	}
	if _, set := steps[0].Args["sandbox"]; set {
		t.Error("inSandbox changed the stored recipe's steps")
	}
	if same := inSandbox(steps, ""); &same[0] != &steps[0] {
		t.Error("no sandbox copied the steps")
	}
}

func TestRunPublishes(t *testing.T) {
	var published []events.ActivityEvent
	runs := &stubRuns{}
	var calls []call
	r := Runner{
		Call:     scripted(map[string]reply{"nmap": {out: portOpen}, "redis-cli": {out: locked}}, &calls),
		Recipes:  stubRecipes{recipes: map[int64]Recipe{1: validRecipe()}},
		Runs:     runs,
		Findings: &stubFindings{},
		Publish:  func(ev events.ActivityEvent) { published = append(published, ev) },
	}
	list := []Finding{{ID: 1, Status: findings.Confirmed}, {ID: 2, Status: findings.Open}}
	if err := r.Run(context.Background(), 7, 3, list, nil); err != nil {
		t.Fatal(err)
	}
	var types []string
	for _, ev := range published {
		types = append(types, ev.Type)
		if ev.Source != events.SourceSystem || ev.Status != events.StatusCompleted {
			t.Errorf("%s published as %s/%s, want a completed system event", ev.Type, ev.Source, ev.Status)
		}
	}
	want := []string{events.TypeRetestStarted, events.TypeRetestChecked, events.TypeFindingStatusChanged, events.TypeRetestChecked, events.TypeRetestFinished}
	if !slices.Equal(types, want) {
		t.Fatalf("published %v, want %v", types, want)
	}
	if checked := published[1]; checked.Payload["finding_id"] != int64(1) || checked.Payload["outcome"] != pgdb.RetestOutcomeFixed ||
		checked.Payload["baseline_engagement_id"] != int64(3) {
		t.Errorf("the first result = %+v", checked)
	}
	moved := published[2]
	if moved.EngagementID != 3 || moved.Payload["finding_id"] != int64(1) || moved.Payload["to"] != findings.Remediated ||
		moved.Payload["by"] != "retest:7" || moved.Payload["retest_run_id"] != int64(7) {
		t.Errorf("the move = %+v, want finding 1 remediated by retest:7 in the baseline", moved)
	}
	done := published[4]
	outcomes, _ := done.Payload["outcomes"].(map[string]int)
	if outcomes[pgdb.RetestOutcomeFixed] != 1 || outcomes[pgdb.RetestOutcomeNotRetestable] != 1 ||
		!strings.Contains(done.Title, "1 fixed, 0 still vulnerable, 0 regressed, 1 not shown either way") {
		t.Errorf("finished = %q %v", done.Title, done.Payload)
	}

	published = nil
	r.Findings = &stubFindings{err: errors.New("refused")}
	if err := r.Run(context.Background(), 8, 3, list[:1], nil); err != nil {
		t.Fatal(err)
	}
	for _, ev := range published {
		if ev.Type == events.TypeFindingStatusChanged {
			t.Error("a move the store refused was published")
		}
	}
}
