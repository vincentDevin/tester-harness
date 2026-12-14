package retest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// Why a retest cannot be set up or started.
var (
	ErrNoSignedBaseline = errors.New("retest: the baseline has no signed Rules of Engagement to retest under")
	ErrNotRetestable    = errors.New("retest: not an open, confirmed or remediated finding of the baseline")
	ErrRoEUnsigned      = errors.New("retest: sign the retest's Rules of Engagement before it runs")
	ErrSecretsMissing   = errors.New("retest: the run was not given every secret its recipes need")
)

// Service sets up retests and starts their runs.
type Service struct {
	Runner *Runner
	Runs   interface {
		Open(ctx context.Context, in pgdb.OpenRetest) (pgdb.RetestRun, pgdb.RoEDocument, error)
		Candidates(ctx context.Context, baselineID int64, ids []int64) ([]pgdb.RetestCandidate, error)
		Get(ctx context.Context, id int64) (pgdb.RetestRun, error)
		PendingFor(ctx context.Context, retestEngagementID int64) (pgdb.RetestRun, error)
	}
	RoEs interface {
		Current(ctx context.Context, engagementID int64) (pgdb.RoEDocument, error)
	}
	Engagements interface {
		Get(ctx context.Context, id int64) (pgdb.Engagement, error)
	}
	// Background is the context a run outlives its request in.
	Background context.Context

	wg sync.WaitGroup
}

// Open sets up a retest of the baseline's findings, or of the given ones: a
// planned retest engagement whose RoE draft is the baseline's signed one
// narrowed to what the findings' recipes re-run, and its pending run.
func (s *Service) Open(ctx context.Context, baselineID int64, findingIDs []int64, requestedBy string) (pgdb.RetestRun, pgdb.RoEDocument, error) {
	current, err := s.RoEs.Current(ctx, baselineID)
	if errors.Is(err, pgdb.ErrNotFound) {
		return pgdb.RetestRun{}, pgdb.RoEDocument{}, ErrNoSignedBaseline
	}
	if err != nil {
		return pgdb.RetestRun{}, pgdb.RoEDocument{}, err
	}
	baseline, err := roe.Parse(current.Document)
	if err != nil {
		return pgdb.RetestRun{}, pgdb.RoEDocument{}, err
	}
	found, err := s.Runs.Candidates(ctx, baselineID, findingIDs)
	if err != nil {
		return pgdb.RetestRun{}, pgdb.RoEDocument{}, err
	}
	ids := make([]int64, 0, len(found))
	for _, c := range found {
		ids = append(ids, c.ID)
	}
	for _, id := range findingIDs {
		if !slices.Contains(ids, id) {
			return pgdb.RetestRun{}, pgdb.RoEDocument{}, fmt.Errorf("%w: finding %d", ErrNotRetestable, id)
		}
	}
	var recipes []Recipe
	for _, id := range ids {
		stored, ok, err := s.Runner.Recipes.Get(ctx, id)
		if err != nil {
			return pgdb.RetestRun{}, pgdb.RoEDocument{}, err
		}
		if r, perr := Parse(stored.Recipe); ok && perr == nil {
			recipes = append(recipes, r)
		}
	}
	doc, err := Draft(baseline, recipes)
	if err != nil {
		return pgdb.RetestRun{}, pgdb.RoEDocument{}, err
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		return pgdb.RetestRun{}, pgdb.RoEDocument{}, err
	}
	return s.Runs.Open(ctx, pgdb.OpenRetest{
		BaselineID: baselineID, FindingIDs: ids, NeedsSecrets: Secrets(recipes), Document: raw, RequestedBy: requestedBy,
		Narrative: fmt.Sprintf("Retest of engagement %d: re-runs the confirming checks of %d of its %d findings under retest, "+
			"against only the hosts those checks reach, each exploit at most once per finding.", baselineID, len(recipes), len(ids)),
	})
}

// Start runs a pending retest in the background, with the secrets its
// recipes need; it refuses one whose RoE is not signed or that was not given
// every secret. Only the needed secrets are held, for the run alone.
func (s *Service) Start(ctx context.Context, runID int64, secrets map[string]string) error {
	run, err := s.Runs.Get(ctx, runID)
	if err != nil {
		return err
	}
	if run.Status != pgdb.RetestPending {
		return pgdb.ErrRetestNotPending
	}
	held := make(map[string]string, len(run.NeedsSecrets))
	var missing []string
	for _, name := range run.NeedsSecrets {
		v, ok := secrets[name]
		if !ok {
			missing = append(missing, name)
		}
		held[name] = v
	}
	if len(missing) > 0 {
		return fmt.Errorf("%w: %s", ErrSecretsMissing, strings.Join(missing, ", "))
	}
	eng, err := s.Engagements.Get(ctx, run.RetestEngagementID)
	if err != nil {
		return err
	}
	if eng.Status != pgdb.EngagementInProgress {
		return fmt.Errorf("%w (engagement %d is %s)", ErrRoEUnsigned, eng.ID, eng.Status)
	}
	bound, err := sandbox.BindEngagement(s.Background, eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, eng.BindState())
	if err != nil {
		return err
	}
	var list []Finding
	if len(run.FindingIDs) > 0 {
		found, err := s.Runs.Candidates(ctx, run.BaselineEngagementID, run.FindingIDs)
		if err != nil {
			return err
		}
		for _, c := range found {
			list = append(list, Finding{ID: c.ID, Status: c.Status})
		}
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		if err := s.Runner.Run(bound, run.ID, run.BaselineEngagementID, list, held); err != nil && s.Runner.Log != nil {
			s.Runner.Log.Warn("A retest run stopped", zap.Int64("retest_run_id", run.ID), zap.Error(err))
		}
	}()
	return nil
}

// StartSigned starts the retest engagement's pending run when its RoE was
// signed, unless the run waits for secrets; it reports whether it started.
func (s *Service) StartSigned(ctx context.Context, engagementID int64) (bool, error) {
	run, err := s.Runs.PendingFor(ctx, engagementID)
	if errors.Is(err, pgdb.ErrNotFound) || (err == nil && len(run.NeedsSecrets) > 0) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err := s.Start(ctx, run.ID, nil); err != nil {
		return false, err
	}
	return true, nil
}

// Wait waits for the runs started so far to end.
func (s *Service) Wait() { s.wg.Wait() }

// Opened is the activity event of a retest set up; the surface that set it
// up says whose act it was.
func Opened(run pgdb.RetestRun, draft pgdb.RoEDocument) events.ActivityEvent {
	return events.ActivityEvent{
		Type: events.TypeRetestOpened, EngagementID: run.RetestEngagementID, Status: events.StatusCompleted,
		Title: fmt.Sprintf("Retest of engagement %d opened as engagement %d: %d finding(s), Rules of Engagement v%d to sign",
			run.BaselineEngagementID, run.RetestEngagementID, len(run.FindingIDs), draft.Version),
		Payload: map[string]any{
			"retest_run_id": run.ID, "baseline_engagement_id": run.BaselineEngagementID, "finding_ids": run.FindingIDs,
			"needs_secrets": run.NeedsSecrets, "roe_id": draft.ID, "version": draft.Version, "requested_by": run.RequestedBy,
		},
	}
}

// Next says what a retest waits for before it runs.
func Next(run pgdb.RetestRun) string {
	next := fmt.Sprintf("An operator signs the retest's Rules of Engagement (engagement %d)", run.RetestEngagementID)
	if len(run.NeedsSecrets) == 0 {
		return next + "; the run then starts by itself."
	}
	return next + fmt.Sprintf(", then starts the run with the secrets its checks need (%s); they are held for the run only, never stored.",
		strings.Join(run.NeedsSecrets, ", "))
}
