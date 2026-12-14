package retest

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/findings"
	"tester-harness/internal/proof"
	"tester-harness/internal/toolapi"
)

// Caller runs one tool call under the context's engagement binding, as
// mcp.Server.CallTool does, and returns its result and execution id.
type Caller func(ctx context.Context, tool string, args map[string]any) (*toolapi.ToolResult, string, error)

// Runner re-runs findings' recipes inside a retest engagement and records
// what each showed.
type Runner struct {
	Call    Caller
	Recipes interface {
		Get(ctx context.Context, findingID int64) (pgdb.RetestRecipe, bool, error)
	}
	Runs interface {
		Start(ctx context.Context, id int64) (pgdb.RetestRun, error)
		Record(ctx context.Context, res pgdb.RetestResult) error
		Finish(ctx context.Context, id int64) (pgdb.RetestRun, error)
	}
	Findings interface {
		Triage(ctx context.Context, findingID int64, in pgdb.TriageInput) (pgdb.FindingEvent, error)
	}
	// ApprovalTimeout is how long an exploit re-run waits for the operator:
	// the run is unattended, so longer than an interactive call.
	ApprovalTimeout time.Duration
	// Publish records the run starting and finishing, and each finding it
	// moves, on the activity log; nil records nothing.
	Publish func(events.ActivityEvent)
	Log     *zap.Logger
}

// Finding is a baseline finding to re-verify, with its status now.
type Finding struct {
	ID     int64
	Status string
}

// planned is a finding with the recipe it is re-verified by, if any.
type planned struct {
	finding Finding
	recipe  *Recipe
	why     string
}

// Run re-verifies the baseline's findings in the run: checks that re-run no
// exploit first, then the exploits one at a time, each held for an operator.
// ctx carries the retest engagement's binding; secrets are the values of the
// recipes' needs_secrets, held for this run only.
func (r *Runner) Run(ctx context.Context, runID, baselineID int64, list []Finding, secrets map[string]string) error {
	run, err := r.Runs.Start(ctx, runID)
	if err != nil {
		return err
	}
	r.publish(events.ActivityEvent{
		Type: events.TypeRetestStarted, EngagementID: run.RetestEngagementID,
		Title:   fmt.Sprintf("Retest run %d of engagement %d started: %d finding(s)", runID, baselineID, len(list)),
		Payload: map[string]any{"retest_run_id": runID, "baseline_engagement_id": baselineID, "findings": len(list)},
	})
	ctx = execgate.WithApprovalTimeout(ctx, r.ApprovalTimeout)
	plans := make([]planned, 0, len(list))
	for _, f := range list {
		p := planned{finding: f}
		switch stored, found, err := r.Recipes.Get(ctx, f.ID); {
		case err != nil:
			p.why = "its recipe could not be read: " + err.Error()
		case !found:
			p.why = "it has no recipe: retest it manually"
		default:
			if recipe, err := Parse(stored.Recipe); err != nil {
				p.why = "its recipe does not hold: " + err.Error()
			} else {
				p.recipe = &recipe
			}
		}
		plans = append(plans, p)
	}
	slices.SortStableFunc(plans, func(a, b planned) int { return boolInt(exploits(a.recipe)) - boolInt(exploits(b.recipe)) })
	outcomes := map[string]int{}
	for _, p := range plans {
		res := r.check(ctx, p, secrets)
		res.RunID, res.FindingID = runID, p.finding.ID
		if err := r.Runs.Record(ctx, res); err != nil {
			return err
		}
		outcomes[res.Outcome]++
		r.publish(events.ActivityEvent{
			Type: events.TypeRetestChecked, EngagementID: run.RetestEngagementID,
			Title: fmt.Sprintf("Retest run %d re-checked finding #%d: %s", runID, p.finding.ID, res.Outcome),
			Payload: map[string]any{"retest_run_id": runID, "baseline_engagement_id": baselineID, "finding_id": p.finding.ID,
				"outcome": res.Outcome, "answered": res.Answered, "execution_ids": res.ExecutionIDs},
		})
		r.move(ctx, runID, baselineID, p.finding, res.Outcome)
	}
	if run, err = r.Runs.Finish(ctx, runID); err != nil {
		return err
	}
	r.publish(events.ActivityEvent{
		Type: events.TypeRetestFinished, EngagementID: run.RetestEngagementID,
		Title: fmt.Sprintf("Retest run %d of engagement %d finished: %d fixed, %d still vulnerable, %d regressed, %d not shown either way",
			runID, baselineID, outcomes[pgdb.RetestOutcomeFixed], outcomes[pgdb.RetestOutcomeStillVulnerable], outcomes[pgdb.RetestOutcomeRegressed],
			len(plans)-outcomes[pgdb.RetestOutcomeFixed]-outcomes[pgdb.RetestOutcomeStillVulnerable]-outcomes[pgdb.RetestOutcomeRegressed]),
		Payload: map[string]any{"retest_run_id": runID, "baseline_engagement_id": baselineID, "outcomes": outcomes},
	})
	return nil
}

func (r *Runner) publish(ev events.ActivityEvent) {
	if r.Publish == nil {
		return
	}
	ev.Source, ev.Status = events.SourceSystem, events.StatusCompleted
	r.Publish(ev)
}

// check re-runs a finding's recipe. Fixed takes a target that answered and
// a predicate that no longer holds; anything less is not fixed.
func (r *Runner) check(ctx context.Context, p planned, secrets map[string]string) pgdb.RetestResult {
	if p.recipe == nil {
		return pgdb.RetestResult{Outcome: pgdb.RetestOutcomeNotRetestable, Detail: p.why}
	}
	recipe := *p.recipe
	for _, name := range recipe.NeedsSecrets {
		if _, ok := secrets[name]; !ok {
			return pgdb.RetestResult{Outcome: pgdb.RetestOutcomeInconclusive, Detail: "the retest was not given " + name}
		}
	}
	answeredOut, ids, refused, _ := r.steps(ctx, recipe.Answered.Steps, secrets)
	if refused != "" {
		return pgdb.RetestResult{Outcome: pgdb.RetestOutcomeRefused, Detail: "the answered check was refused: " + refused, ExecutionIDs: ids}
	}
	answered := proof.Evaluate(recipe.Answered.Predicate, answeredOut).Held
	out, more, refused, failed := r.steps(ctx, inSandbox(recipe.Steps, recipe.Sandbox), secrets)
	res := pgdb.RetestResult{Answered: answered, ExecutionIDs: append(ids, more...)}
	if refused != "" {
		res.Outcome, res.Detail = pgdb.RetestOutcomeRefused, "the check was refused: "+refused
		return res
	}
	pr := proof.Evaluate(recipe.Predicate, out)
	res.Proof, _ = json.Marshal(pr)
	switch {
	case pr.Held && p.finding.Status == findings.Remediated:
		res.Outcome, res.Detail = pgdb.RetestOutcomeRegressed, "the fix no longer holds: "+pr.Reason
	case pr.Held:
		res.Outcome, res.Detail = pgdb.RetestOutcomeStillVulnerable, pr.Reason
	case !answered:
		res.Outcome, res.Detail = pgdb.RetestOutcomeInconclusive, "the target did not answer, so the check proves nothing"
	case failed:
		res.Outcome, res.Detail = pgdb.RetestOutcomeInconclusive, "a step failed, so the check proves nothing"
	default:
		res.Outcome, res.Detail = pgdb.RetestOutcomeFixed, "the target answered and the predicate no longer holds"
	}
	return res
}

// steps runs a check's calls in order: their output together, their
// execution ids, the rule that refused one (and stopped the rest), and
// whether one failed. A refusal is what the gate or the exploit tool noted
// on the call's context, never read from the tool's text.
func (r *Runner) steps(ctx context.Context, steps []Step, secrets map[string]string) (string, []string, string, bool) {
	var out strings.Builder
	var ids []string
	failed := false
	for _, s := range steps {
		callCtx, refusal := execgate.WithRefusal(ctx)
		res, id, err := r.Call(callCtx, s.Tool, withSecrets(s.Args, secrets))
		if id != "" {
			ids = append(ids, id)
		}
		if rule := refusal.Rule(); rule != "" {
			return out.String(), ids, rule, failed
		}
		if err != nil {
			failed = true
			out.WriteString(err.Error() + "\n")
		}
		if res == nil {
			continue
		}
		for _, c := range res.Content {
			out.WriteString(c.Text + "\n")
		}
		if res.IsError {
			failed = true
		}
	}
	return out.String(), ids, "", failed
}

// move applies what the check showed to the baseline finding, as the run.
func (r *Runner) move(ctx context.Context, runID, baselineID int64, f Finding, outcome string) {
	in := pgdb.TriageInput{ActorKind: findings.ActorRetest, Actor: fmt.Sprintf("retest:%d", runID), EngagementID: baselineID}
	switch outcome {
	case pgdb.RetestOutcomeFixed:
		in.To, in.Note = findings.Remediated, "a retest ran its check against a target that answered, and the finding no longer held"
	case pgdb.RetestOutcomeRegressed:
		in.To, in.Note = findings.Confirmed, "a retest found the finding holding again after its fix"
	default:
		return
	}
	ev, err := r.Findings.Triage(ctx, f.ID, in)
	if err != nil {
		if r.Log != nil {
			r.Log.Warn("A retest could not move the finding", zap.Int64("finding_id", f.ID), zap.Int64("retest_run_id", runID), zap.Error(err))
		}
		return
	}
	r.publish(events.ActivityEvent{
		Type: events.TypeFindingStatusChanged, EngagementID: baselineID,
		Title:   fmt.Sprintf("Finding #%d moved from %s to %s by %s", f.ID, ev.FromStatus, ev.ToStatus, in.Actor),
		Payload: map[string]any{"finding_id": f.ID, "by": in.Actor, "from": ev.FromStatus, "to": ev.ToStatus, "retest_run_id": runID},
	})
}

const exploitTool = "run_exploit"

func exploits(r *Recipe) bool {
	if r == nil {
		return false
	}
	return slices.ContainsFunc(r.Steps, func(s Step) bool { return s.Tool == exploitTool })
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// inSandbox gives each exploit step that names none the sandbox the proof
// ran in.
func inSandbox(steps []Step, name string) []Step {
	if name == "" {
		return steps
	}
	out := slices.Clone(steps)
	for i, s := range out {
		if _, set := s.Args["sandbox"]; s.Tool == exploitTool && !set {
			args := maps.Clone(s.Args)
			if args == nil {
				args = map[string]any{}
			}
			args["sandbox"] = name
			out[i].Args = args
		}
	}
	return out
}

// withSecrets is args with the retest's secrets put back: a top-level
// argument or a module option of the same name.
func withSecrets(args map[string]any, secrets map[string]string) map[string]any {
	out := make(map[string]any, len(args))
	for k, v := range args {
		out[k] = v
	}
	if opts, ok := args["options"].(map[string]any); ok {
		copied := make(map[string]any, len(opts))
		for k, v := range opts {
			copied[k] = v
		}
		for k := range copied {
			if v, ok := secrets[k]; ok {
				copied[k] = v
			}
		}
		out["options"] = copied
	}
	for k := range out {
		if v, ok := secrets[k]; ok {
			out[k] = v
		}
	}
	return out
}
