package scheduler

import (
	"context"
	"fmt"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/valdrift"
)

// slowerThreshold is the latency rise that marks a still-detected pair slower.
const slowerThreshold = time.Minute

// ValidationRunResults is one validation run with its pair results.
type ValidationRunResults struct {
	pgdb.ValidationRun
	Results []pgdb.ValidationResult `json:"results"`
}

// ValidationHistory is a validation job's recent runs, newest first, and the
// drift of its latest finished run against the one before.
type ValidationHistory struct {
	JobID       int64                  `json:"job_id"`
	Runs        []ValidationRunResults `json:"runs"`
	Drift       []valdrift.Drift       `json:"drift"`
	Regressions int                    `json:"regressions"`
}

// LoadValidationHistory reads a job's latest limit validation runs with their
// results and computes the drift between its two latest finished runs (the
// only finished run is all new baselines).
func LoadValidationHistory(ctx context.Context, store *pgdb.ValidationRuns, jobID int64, limit int) (ValidationHistory, error) {
	h := ValidationHistory{JobID: jobID, Runs: []ValidationRunResults{}, Drift: []valdrift.Drift{}}
	runs, err := store.RunsForJob(ctx, jobID, limit)
	if err != nil {
		return h, err
	}
	var finished [][]pgdb.ValidationResult
	for _, r := range runs {
		results, err := store.Results(ctx, r.ID)
		if err != nil {
			return h, err
		}
		h.Runs = append(h.Runs, ValidationRunResults{ValidationRun: r, Results: results})
		if r.Status != pgdb.ValidationStatusRunning {
			finished = append(finished, results)
		}
	}
	switch len(finished) {
	case 0:
	case 1:
		h.Drift = valdrift.Compare(nil, driftResults(finished[0]), slowerThreshold.Milliseconds())
	default:
		h.Drift = valdrift.Compare(driftResults(finished[1]), driftResults(finished[0]), slowerThreshold.Milliseconds())
	}
	h.Regressions = len(valdrift.Regressions(h.Drift))
	return h, nil
}

// publishRegressions compares a finished run with the job's previous finished
// run and publishes a detection_regressed event for each pair that stopped
// being detected. It returns the drift, or nil when it cannot be computed.
func (s *Scheduler) publishRegressions(ctx context.Context, job pgdb.ScheduledJob, runID int64, current []pgdb.ValidationResult) []valdrift.Drift {
	runs, err := s.validations.RunsForJob(ctx, job.ID, 20)
	if err != nil {
		return nil
	}
	var previous []pgdb.ValidationResult
	for _, r := range runs {
		if r.ID == runID || r.Status == pgdb.ValidationStatusRunning {
			continue
		}
		if previous, err = s.validations.Results(ctx, r.ID); err != nil {
			return nil
		}
		break
	}
	drift := valdrift.Compare(driftResults(previous), driftResults(current), slowerThreshold.Milliseconds())
	if s.bus == nil {
		return drift
	}
	for _, d := range valdrift.Regressions(drift) {
		s.bus.Publish(events.ActivityEvent{
			Type: events.TypeDetectionRegressed, Source: events.SourceSystem, Status: events.StatusCompleted,
			ToolName: "scheduler", EngagementID: *job.EngagementID, Severity: "high",
			Title: fmt.Sprintf("Detection regressed: %s on %s is no longer detected", d.TechniqueID, d.Box),
			Payload: map[string]any{
				"job_id": job.ID, "validation_run_id": runID, "technique_id": d.TechniqueID, "box": d.Box,
				events.PayloadATTCKID: d.ATTCK, "previous": d.Previous, "current": d.Current,
			},
		})
	}
	return drift
}

func driftResults(in []pgdb.ValidationResult) []valdrift.Result {
	out := make([]valdrift.Result, 0, len(in))
	for _, r := range in {
		var latency int64
		if r.LatencyMS != nil {
			latency = *r.LatencyMS
		}
		out = append(out, valdrift.Result{TechniqueID: r.TechniqueID, Box: r.Box, ATTCK: r.ATTCK,
			Verdict: valdrift.Verdict(r.Verdict), LatencyMS: latency})
	}
	return out
}
