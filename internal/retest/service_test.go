package retest

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/findings"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// stubStore is the retest store: runs to open, read and start, and the
// baseline's candidates.
type stubStore struct {
	*stubRuns
	candidates []pgdb.RetestCandidate
	runs       map[int64]pgdb.RetestRun
	opened     []pgdb.OpenRetest
	err        error
}

func (s *stubStore) Open(_ context.Context, in pgdb.OpenRetest) (pgdb.RetestRun, pgdb.RoEDocument, error) {
	s.opened = append(s.opened, in)
	return pgdb.RetestRun{ID: 9, FindingIDs: in.FindingIDs, NeedsSecrets: in.NeedsSecrets}, pgdb.RoEDocument{Document: in.Document}, s.err
}

func (s *stubStore) Candidates(_ context.Context, _ int64, ids []int64) ([]pgdb.RetestCandidate, error) {
	if s.err != nil {
		return nil, s.err
	}
	var out []pgdb.RetestCandidate
	for _, c := range s.candidates {
		if len(ids) == 0 || slices.Contains(ids, c.ID) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (s *stubStore) Get(_ context.Context, id int64) (pgdb.RetestRun, error) {
	run, ok := s.runs[id]
	if !ok {
		return pgdb.RetestRun{}, pgdb.ErrNotFound
	}
	return run, nil
}

func (s *stubStore) PendingFor(_ context.Context, engagementID int64) (pgdb.RetestRun, error) {
	if s.err != nil {
		return pgdb.RetestRun{}, s.err
	}
	for _, run := range s.runs {
		if run.RetestEngagementID == engagementID && run.Status == pgdb.RetestPending {
			return run, nil
		}
	}
	return pgdb.RetestRun{}, pgdb.ErrNotFound
}

type stubRoEs map[int64]string

func (s stubRoEs) Current(_ context.Context, id int64) (pgdb.RoEDocument, error) {
	doc, ok := s[id]
	if !ok {
		return pgdb.RoEDocument{}, pgdb.ErrNotFound
	}
	return pgdb.RoEDocument{Document: json.RawMessage(doc)}, nil
}

type stubEngagements map[int64]pgdb.Engagement

func (s stubEngagements) Get(_ context.Context, id int64) (pgdb.Engagement, error) {
	e, ok := s[id]
	if !ok {
		return pgdb.Engagement{}, pgdb.ErrNotFound
	}
	return e, nil
}

const baselineRoE = `{"schema_version": 2, "scope": {"cidrs": ["198.51.100.0/24"]}}`

func newService(store *stubStore, recipes map[int64]Recipe, calls *[]call) *Service {
	return &Service{
		Runner: &Runner{
			Call:     scripted(map[string]reply{"nmap": {out: portOpen}, "redis-cli": {out: locked}}, calls),
			Recipes:  stubRecipes{recipes: recipes},
			Runs:     store,
			Findings: &stubFindings{},
			Log:      zap.NewNop(),
		},
		Runs: store,
		RoEs: stubRoEs{3: baselineRoE},
		Engagements: stubEngagements{
			20: {ID: 20, Status: pgdb.EngagementInProgress, Target: "198.51.100.10", Scope: []byte(`{"cidrs": ["198.51.100.10/32"]}`)},
			21: {ID: 21, Status: pgdb.EngagementPlanned, Target: "198.51.100.10"},
		},
		Background: context.Background(),
	}
}

func TestServiceOpen(t *testing.T) {
	withSecret := validRecipe()
	withSecret.NeedsSecrets = []string{"PASSWORD"}
	store := &stubStore{stubRuns: &stubRuns{}, candidates: []pgdb.RetestCandidate{{ID: 1, Status: findings.Confirmed}, {ID: 2, Status: findings.Remediated}, {ID: 3, Status: findings.Open}}}
	s := newService(store, map[int64]Recipe{1: validRecipe(), 2: withSecret}, nil)
	ctx := context.Background()

	if _, _, err := s.Open(ctx, 3, nil, "op"); err != nil {
		t.Fatal(err)
	}
	in := store.opened[0]
	if in.BaselineID != 3 || in.RequestedBy != "op" || !slices.Equal(in.FindingIDs, []int64{1, 2, 3}) || !slices.Equal(in.NeedsSecrets, []string{"PASSWORD"}) {
		t.Errorf("opened %+v: every candidate, the secrets its recipes need", in)
	}
	if !strings.Contains(in.Narrative, "2 of its 3 findings") {
		t.Errorf("narrative %q, want it to say how many findings have a check to re-run", in.Narrative)
	}
	doc, err := roe.Parse(in.Document)
	if err != nil {
		t.Fatal(err)
	}
	var scope sandbox.Scope
	if err := json.Unmarshal(doc.Scope, &scope); err != nil || !slices.Equal(scope.CIDRs, []string{"198.51.100.10/32"}) {
		t.Errorf("draft scope %v (%v), want the one host the recipes reach", scope.CIDRs, err)
	}

	if _, _, err := s.Open(ctx, 3, []int64{2}, "op"); err != nil || !slices.Equal(store.opened[1].FindingIDs, []int64{2}) {
		t.Errorf("a retest of one finding: %v, %v", store.opened[1].FindingIDs, err)
	}
	for name, tc := range map[string]struct {
		baseline int64
		ids      []int64
		want     error
	}{
		"a baseline without a signed RoE":       {baseline: 4, want: ErrNoSignedBaseline},
		"a finding that is not a candidate":     {baseline: 3, ids: []int64{2, 7}, want: ErrNotRetestable},
		"findings none of whose checks re-runs": {baseline: 3, ids: []int64{3}, want: ErrNothingToRetest},
	} {
		if _, _, err := s.Open(ctx, tc.baseline, tc.ids, "op"); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if len(store.opened) != 2 {
		t.Errorf("%d retests opened, want the two that could be", len(store.opened))
	}

	bad := newService(&stubStore{stubRuns: &stubRuns{}, err: errors.New("down")}, nil, nil)
	if _, _, err := bad.Open(ctx, 3, nil, "op"); err == nil {
		t.Error("a store that cannot list candidates opened a retest")
	}
	broken := newService(store, nil, nil)
	broken.RoEs = stubRoEs{3: `{"scope": []}`}
	if _, _, err := broken.Open(ctx, 3, nil, "op"); err == nil {
		t.Error("a baseline RoE that does not parse was cloned")
	}
	unreadable := newService(store, nil, nil)
	unreadable.Runner.Recipes = stubRecipes{err: errors.New("down")}
	if _, _, err := unreadable.Open(ctx, 3, nil, "op"); err == nil {
		t.Error("a retest was opened without reading its recipes")
	}
}

func TestServiceStart(t *testing.T) {
	withSecret := validRecipe()
	withSecret.Steps[0].Args["password"] = "***"
	withSecret.NeedsSecrets = []string{"password"}
	store := &stubStore{
		stubRuns:   &stubRuns{},
		candidates: []pgdb.RetestCandidate{{ID: 1, Status: findings.Confirmed}},
		runs: map[int64]pgdb.RetestRun{
			1: {ID: 1, BaselineEngagementID: 3, RetestEngagementID: 20, Status: pgdb.RetestPending, FindingIDs: []int64{1}, NeedsSecrets: []string{"password"}},
			2: {ID: 2, RetestEngagementID: 21, Status: pgdb.RetestPending},
			3: {ID: 3, RetestEngagementID: 20, Status: pgdb.RetestFinished},
			4: {ID: 4, RetestEngagementID: 404, Status: pgdb.RetestPending},
		},
	}
	var calls []call
	s := newService(store, map[int64]Recipe{1: withSecret}, &calls)
	ctx := context.Background()

	for name, tc := range map[string]struct {
		run     int64
		secrets map[string]string
		want    error
	}{
		"a run that is not there":        {run: 99, want: pgdb.ErrNotFound},
		"a run already finished":         {run: 3, want: pgdb.ErrRetestNotPending},
		"a run missing its secret":       {run: 1, secrets: map[string]string{"other": "x"}, want: ErrSecretsMissing},
		"a run whose RoE is not signed":  {run: 2, want: ErrRoEUnsigned},
		"a run whose engagement is gone": {run: 4, want: pgdb.ErrNotFound},
	} {
		if err := s.Start(ctx, tc.run, tc.secrets); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if err := s.Start(ctx, 1, nil); err == nil || !strings.Contains(err.Error(), "password") {
		t.Errorf("a run started without its secret: %v, want the missing one named", err)
	}
	if err := s.Start(ctx, 1, map[string]string{"password": "s3cret", "unused": "x"}); err != nil {
		t.Fatalf("start: %v", err)
	}
	s.Wait()
	if len(store.results) != 1 || store.results[0].Outcome != pgdb.RetestOutcomeFixed || store.results[0].RunID != 1 {
		t.Fatalf("results %+v, want the finding re-checked as fixed", store.results)
	}
	if got := calls[1].args["password"]; got != "s3cret" {
		t.Errorf("the step got password %v, want the secret the run was given", got)
	}
}

func TestServiceStartSigned(t *testing.T) {
	store := &stubStore{
		stubRuns: &stubRuns{},
		runs: map[int64]pgdb.RetestRun{
			1: {ID: 1, RetestEngagementID: 20, Status: pgdb.RetestPending},
			2: {ID: 2, RetestEngagementID: 22, Status: pgdb.RetestPending, NeedsSecrets: []string{"password"}},
			3: {ID: 3, RetestEngagementID: 21, Status: pgdb.RetestPending},
		},
	}
	s := newService(store, nil, nil)
	ctx := context.Background()
	for name, tc := range map[string]struct {
		engagement int64
		started    bool
		err        bool
	}{
		"a signed retest":                 {engagement: 20, started: true},
		"a retest that waits for secrets": {engagement: 22},
		"an engagement that is no retest": {engagement: 30},
		"a retest that cannot start":      {engagement: 21, err: true},
	} {
		started, err := s.StartSigned(ctx, tc.engagement)
		if started != tc.started || (err != nil) != tc.err {
			t.Errorf("%s: started %v, %v", name, started, err)
		}
	}
	s.Wait()
	store.err = errors.New("down")
	if _, err := s.StartSigned(ctx, 20); err == nil {
		t.Error("a store that cannot be read started nothing and said nothing")
	}
}

func TestOpenedAndNext(t *testing.T) {
	run := pgdb.RetestRun{ID: 5, BaselineEngagementID: 3, RetestEngagementID: 20, FindingIDs: []int64{1, 2}, RequestedBy: "op"}
	ev := Opened(run, pgdb.RoEDocument{ID: 40, Version: 1})
	if ev.Type != events.TypeRetestOpened || ev.EngagementID != 20 || ev.Payload["baseline_engagement_id"] != int64(3) ||
		ev.Payload["roe_id"] != int64(40) || !strings.Contains(ev.Title, "2 finding(s)") {
		t.Errorf("Opened = %+v", ev)
	}
	if got := Next(run); !strings.Contains(got, "engagement 20") || !strings.Contains(got, "starts by itself") {
		t.Errorf("Next without secrets = %q", got)
	}
	run.NeedsSecrets = []string{"API_KEY", "PASSWORD"}
	if got := Next(run); !strings.Contains(got, "API_KEY, PASSWORD") || strings.Contains(got, "by itself") {
		t.Errorf("Next with secrets = %q", got)
	}
}
