package scheduler

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"time"

	"tester-harness/internal/boundary"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/valdrift"
)

// Validation job defaults and bounds.
const (
	defaultSettle            = 180 * time.Second
	defaultValidationTimeout = time.Hour
	maxValidationTimeout     = 24 * time.Hour
	maxValidationPairs       = 50
	teardownTimeout          = 2 * time.Minute
)

// validationSpec is a validation job: every technique on every box, each
// deployed, left to settle, adjudicated and torn down.
type validationSpec struct {
	Techniques     []string `json:"techniques"`
	Boxes          []string `json:"boxes"`
	Listener       string   `json:"listener"`
	SettleSeconds  int      `json:"settle_seconds"`
	Source         string   `json:"source"`
	TTLMinutes     int      `json:"ttl_minutes"`
	TimeoutMinutes int      `json:"timeout_minutes"`
}

// validationPair is one (technique, box) outcome, as reported in the run output.
type validationPair struct {
	pgdb.ValidationResult
	TestID        int64  `json:"test_id,omitempty"`
	Error         string `json:"error,omitempty"`
	TeardownError string `json:"teardown_error,omitempty"`
}

var deployedTestID = regexp.MustCompile(`Deployed persistence test #(\d+)`)

// SetValidationRuns gives the scheduler the store validation jobs record into.
func (s *Scheduler) SetValidationRuns(v *pgdb.ValidationRuns) {
	if v != nil {
		s.validations = v
	}
}

func (s *Scheduler) runValidation(ctx context.Context, job pgdb.ScheduledJob, jobRunID int64) (string, string, json.RawMessage) {
	if s.server == nil || s.validations == nil {
		return pgdb.JobRunError, "validation needs the mcp server and the validation store", nil
	}
	var spec validationSpec
	if err := unmarshalSpec(job.Spec, &spec); err != nil {
		return pgdb.JobRunError, "invalid validation spec: " + err.Error(), nil
	}
	pairs := len(spec.Techniques) * len(spec.Boxes)
	if pairs == 0 || pairs > maxValidationPairs {
		return pgdb.JobRunError, fmt.Sprintf("a validation job needs 1 to %d technique and box pairs, not %d", maxValidationPairs, pairs), nil
	}
	bound, err := s.bindEngagement(ctx, *job.EngagementID)
	if err != nil {
		return pgdb.JobRunError, err.Error(), nil
	}
	runID, err := s.validations.StartRun(ctx, jobRunID, *job.EngagementID)
	if err != nil {
		return pgdb.JobRunError, err.Error(), nil
	}

	runCtx, cancel := context.WithTimeout(bound, spec.timeout())
	defer cancel()
	// Recording and teardown outlive the run's deadline.
	keep := context.WithoutCancel(bound)
	results := make([]validationPair, 0, pairs)
	counts := map[string]int{}
	for _, tech := range spec.Techniques {
		for _, box := range spec.Boxes {
			p := s.validatePair(runCtx, keep, spec, tech, box)
			p.RunID = runID
			if err := s.validations.RecordResult(keep, p.ValidationResult); err != nil {
				p.Verdict, p.Error = pgdb.ValidationVerdictError, joinErr(p.Error, err.Error())
			}
			counts[p.Verdict]++
			results = append(results, p)
		}
	}

	status, runStatus := pgdb.JobRunOK, pgdb.ValidationStatusOK
	switch errs := counts[pgdb.ValidationVerdictError]; {
	case errs == pairs:
		status, runStatus = pgdb.JobRunError, pgdb.ValidationStatusError
	case errs > 0:
		status, runStatus = pgdb.JobRunPartial, pgdb.ValidationStatusPartial
	}
	if err := s.validations.FinishRun(keep, runID, runStatus); err != nil {
		status = pgdb.JobRunError
	}
	recorded := make([]pgdb.ValidationResult, 0, len(results))
	for _, p := range results {
		recorded = append(recorded, p.ValidationResult)
	}
	drift := s.publishRegressions(keep, job, runID, recorded)
	summary := fmt.Sprintf("validation: %d pairs — %d detected, %d missed, %d unknown, %d error; %d regressed",
		pairs, counts[pgdb.ValidationVerdictDetected], counts[pgdb.ValidationVerdictMissed],
		counts[pgdb.ValidationVerdictUnknown], counts[pgdb.ValidationVerdictError], len(valdrift.Regressions(drift)))
	return status, summary, marshalOutput(map[string]any{"validation_run_id": runID, "results": results, "drift": drift})
}

// validatePair deploys one technique on one box, waits for it to act and the
// source to ingest it, adjudicates it and always tears it down. Every step is
// the gated tool call an agent would make.
func (s *Scheduler) validatePair(ctx, keep context.Context, spec validationSpec, tech, box string) (p validationPair) {
	p = validationPair{ValidationResult: pgdb.ValidationResult{TechniqueID: tech, Box: box, Verdict: pgdb.ValidationVerdictError}}
	deployArgs := map[string]interface{}{"box": box, "technique": tech, "listener": spec.Listener}
	if spec.TTLMinutes > 0 {
		deployArgs["ttl_minutes"] = float64(spec.TTLMinutes)
	}
	text, err := s.call(ctx, "beacon_test_deploy", deployArgs)
	if err != nil {
		p.Error = "deploy: " + err.Error()
		return p
	}
	m := deployedTestID.FindStringSubmatch(text)
	if m == nil {
		p.Error = "deploy: no test id in " + excerpt(text, 200)
		return p
	}
	p.TestID, _ = strconv.ParseInt(m[1], 10, 64)
	defer func() {
		tctx, cancel := context.WithTimeout(keep, teardownTimeout)
		defer cancel()
		if _, err := s.call(tctx, "beacon_test_teardown", map[string]interface{}{"test_id": float64(p.TestID)}); err != nil {
			p.TeardownError = err.Error()
		}
	}()

	if err := s.sleep(ctx, spec.settle()); err != nil {
		p.Error = "settle: " + err.Error()
		return p
	}
	adjArgs := map[string]interface{}{"test_id": float64(p.TestID)}
	if spec.Source != "" {
		adjArgs["source"] = spec.Source
	}
	text, err = s.call(ctx, mcp.ToolAdjudicate, adjArgs)
	if err != nil {
		p.Error = "adjudicate: " + err.Error()
		return p
	}
	var res pgdb.DetectionResult
	if err := json.Unmarshal([]byte(boundary.Unwrap(text)), &res); err != nil {
		p.Error = "adjudicate: unreadable result: " + err.Error()
		return p
	}
	obs := res.ObservationID
	p.ATTCK, p.MatchBasis, p.RuleID = res.ATTCKTechniqueID, res.MatchBasis, res.RuleID
	p.LatencyMS, p.ObservationID = res.DetectionLatencyMS, &obs
	p.Verdict = validationVerdict(res.Verdict)
	return p
}

// call runs a tool and returns its text, or an error for a failed call or an
// error result.
func (s *Scheduler) call(ctx context.Context, tool string, args map[string]interface{}) (string, error) {
	res, _, err := s.server.CallTool(ctx, tool, args)
	text := resultText(res)
	switch {
	case err != nil:
		return text, err
	case res != nil && res.IsError:
		return text, fmt.Errorf("%s", excerpt(firstLine(text), 300))
	}
	return text, nil
}

// validationVerdict maps a detection verdict onto the validation results'
// verdicts. A partial (loosely matched) alert still fired, so it counts as
// detected; its match basis says how loosely.
func validationVerdict(v string) string {
	switch v {
	case pgdb.ValidationVerdictDetected, "partial":
		return pgdb.ValidationVerdictDetected
	case pgdb.ValidationVerdictMissed:
		return pgdb.ValidationVerdictMissed
	}
	return pgdb.ValidationVerdictUnknown
}

func (v validationSpec) settle() time.Duration {
	if v.SettleSeconds > 0 {
		return time.Duration(v.SettleSeconds) * time.Second
	}
	return defaultSettle
}

func (v validationSpec) timeout() time.Duration {
	d := time.Duration(v.TimeoutMinutes) * time.Minute
	if d <= 0 {
		return defaultValidationTimeout
	}
	return min(d, maxValidationTimeout)
}

// sleepCtx waits d or until ctx ends.
func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func joinErr(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
