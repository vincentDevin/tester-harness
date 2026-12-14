// Package scheduler runs persisted jobs on cron schedules. A Scheduler loads
// ScheduledJob rows, registers them with a cron engine, and on each fire
// dispatches by kind — discovery sweeps, tool playbooks, outbound HTTP
// triggers, or detection validation runs — recording each run and publishing events. Jobs can be added,
// removed, reloaded from the store, or fired immediately with RunNow.
package scheduler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/discovery"
	"tester-harness/internal/egress"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"github.com/robfig/cron/v3"
	"go.uber.org/zap"
)

// engagementLookup is the part of the engagements store the scheduler needs.
type engagementLookup interface {
	Get(ctx context.Context, id int64) (pgdb.Engagement, error)
}

type Scheduler struct {
	jobs        *pgdb.ScheduledJobs
	runs        *pgdb.JobRuns
	server      *mcp.Server
	sweeper     *discovery.Sweeper
	engagements engagementLookup
	validations *pgdb.ValidationRuns
	// sleep waits between a validation's deploy and its adjudication.
	sleep  func(ctx context.Context, d time.Duration) error
	bus    events.Bus
	egress *egress.Governor
	logger *zap.Logger

	// clMu guards clients: one client per trigger URL, each pinned to it.
	clMu    sync.Mutex
	clients map[string]*http.Client

	mu      sync.Mutex
	cron    *cron.Cron
	entries map[int64]cron.EntryID
	runCtx  context.Context
	// stopping refuses new runs once Stop has begun, so no run is added to wg
	// while Stop waits on it.
	stopping bool
	wg       sync.WaitGroup
}

func New(
	jobs *pgdb.ScheduledJobs,
	runs *pgdb.JobRuns,
	server *mcp.Server,
	sweeper *discovery.Sweeper,
	bus events.Bus,
	gov *egress.Governor,
	logger *zap.Logger,
) *Scheduler {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &Scheduler{
		jobs:    jobs,
		runs:    runs,
		server:  server,
		sweeper: sweeper,
		bus:     bus,
		egress:  gov,
		clients: make(map[string]*http.Client),
		sleep:   sleepCtx,
		logger:  logger,
		entries: make(map[int64]cron.EntryID),
	}
}

// SetEngagements gives the scheduler the engagements store, so a playbook job
// with an engagement runs its steps under that engagement's scope binding.
func (s *Scheduler) SetEngagements(e *pgdb.Engagements) {
	if e != nil {
		s.engagements = e
	}
}

// Start registers the enabled jobs and starts firing them. ctx bounds every
// scheduled run, so it must live as long as the scheduler (main passes the
// process context); Stop, not ctx, ends the schedule.
func (s *Scheduler) Start(ctx context.Context) error {
	if s.jobs == nil || s.runs == nil {
		return errors.New("scheduler: stores not configured")
	}

	jobs, err := s.jobs.ListEnabled(ctx)
	if err != nil {
		return fmt.Errorf("scheduler: load enabled jobs: %w", err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cron != nil {
		return errors.New("scheduler: already started")
	}
	s.runCtx = ctx
	s.stopping = false
	s.cron = cron.New()
	s.entries = make(map[int64]cron.EntryID)

	registered := 0
	for _, j := range jobs {
		if err := s.registerLocked(j); err != nil {
			s.logger.Warn("scheduler: skipping job with invalid cron",
				zap.Int64("job_id", j.ID), zap.String("name", j.Name),
				zap.String("cron", j.Cron), zap.Error(err))
			continue
		}
		registered++
	}
	s.cron.Start()
	s.logger.Info("scheduler: started", zap.Int("jobs", registered))
	return nil
}

// Stop stops firing jobs, refuses new runs and waits for the ones running.
func (s *Scheduler) Stop() {
	s.mu.Lock()
	c := s.cron
	s.cron = nil
	s.entries = make(map[int64]cron.EntryID)
	s.stopping = true
	s.mu.Unlock()

	if c != nil {
		// Wait for jobs cron already launched: fire may not have reached wg.Add yet.
		<-c.Stop().Done()
	}
	s.wg.Wait()
}

// Add schedules job, replacing its current schedule. A job whose new cron is
// invalid keeps its current schedule.
func (s *Scheduler) Add(job pgdb.ScheduledJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cron == nil {
		return errors.New("scheduler: not started")
	}
	return s.registerLocked(job)
}

func (s *Scheduler) Remove(id int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cron == nil {
		return
	}
	if eid, ok := s.entries[id]; ok {
		s.cron.Remove(eid)
		delete(s.entries, id)
	}
}

// RunNow runs job id once, now. Its next_run_at then reflects the live
// schedule: none for a job the scheduler has not registered (disabled, or
// before Start).
func (s *Scheduler) RunNow(ctx context.Context, id int64) (pgdb.ScheduledJob, error) {
	if s.jobs == nil || s.runs == nil {
		return pgdb.ScheduledJob{}, errors.New("scheduler: stores not configured")
	}
	if _, ok := s.begin(); !ok {
		return pgdb.ScheduledJob{}, errors.New("scheduler: stopped")
	}
	defer s.wg.Done()
	job, err := s.jobs.Get(ctx, id)
	if err != nil {
		return pgdb.ScheduledJob{}, err
	}
	s.runJob(ctx, job)
	return job, nil
}

// begin counts a run that is about to start, unless Stop has begun; it also
// returns the context scheduled runs use.
func (s *Scheduler) begin() (context.Context, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping {
		return nil, false
	}
	s.wg.Add(1)
	return s.runCtx, true
}

// registerLocked schedules job, then drops its previous schedule, so a cron
// that does not parse leaves the job as it was.
func (s *Scheduler) registerLocked(job pgdb.ScheduledJob) error {
	jb := job
	eid, err := s.cron.AddFunc(jb.Cron, func() { s.fire(jb) })
	if err != nil {
		return fmt.Errorf("register job %d (%s) cron %q: %w", jb.ID, jb.Name, jb.Cron, err)
	}
	if old, ok := s.entries[jb.ID]; ok {
		s.cron.Remove(old)
	}
	s.entries[jb.ID] = eid
	return nil
}

func (s *Scheduler) fire(job pgdb.ScheduledJob) {
	ctx, ok := s.begin()
	if !ok {
		return
	}
	defer s.wg.Done()
	if ctx == nil {
		ctx = context.Background()
	}
	s.runJob(ctx, job)
}

func (s *Scheduler) runJob(ctx context.Context, job pgdb.ScheduledJob) {
	started := time.Now()

	runID, err := s.runs.Start(ctx, job.ID, job.EngagementID)
	if err != nil {
		s.logger.Error("scheduler: could not open job run",
			zap.Int64("job_id", job.ID), zap.Error(err))
		return
	}

	status, summary, output := s.dispatch(ctx, job, runID)

	if err := s.runs.Finish(ctx, runID, status, summary, output); err != nil {
		s.logger.Warn("scheduler: could not finish job run",
			zap.Int64("job_id", job.ID), zap.Int64("run_id", runID), zap.Error(err))
	}

	finished := time.Now()
	next := s.nextRun(job.ID)
	if err := s.jobs.UpdateRunTimes(ctx, job.ID, &finished, next); err != nil {
		s.logger.Warn("scheduler: could not update run times",
			zap.Int64("job_id", job.ID), zap.Error(err))
	}

	s.publish(job, status, summary, finished.Sub(started))
}

func (s *Scheduler) dispatch(ctx context.Context, job pgdb.ScheduledJob, runID int64) (status, summary string, output json.RawMessage) {
	if reason := s.inactiveReason(ctx, job); reason != "" {
		return pgdb.JobRunError, "skipped: " + reason, nil
	}
	switch job.Kind {
	case pgdb.JobKindDiscovery:
		return s.runDiscovery(ctx, job)
	case pgdb.JobKindPlaybook:
		return s.runPlaybook(ctx, job)
	case pgdb.JobKindTrigger:
		return s.runTrigger(ctx, job)
	case pgdb.JobKindValidation:
		return s.runValidation(ctx, job, runID)
	default:
		return pgdb.JobRunError, fmt.Sprintf("unknown job kind %q", job.Kind), nil
	}
}

// inactiveReason says why a job must not run now, or "" if it may. Jobs run
// only under an engagement that is still in progress, so finishing an
// engagement stops its jobs and nothing runs unscoped.
func (s *Scheduler) inactiveReason(ctx context.Context, job pgdb.ScheduledJob) string {
	if job.EngagementID == nil {
		return "job is not bound to an engagement"
	}
	if s.engagements == nil {
		return "engagements store not configured"
	}
	eng, err := s.engagements.Get(ctx, *job.EngagementID)
	if err != nil {
		return fmt.Sprintf("engagement %d could not be loaded", *job.EngagementID)
	}
	if eng.Status != "in_progress" {
		return fmt.Sprintf("engagement %d is %s", eng.ID, eng.Status)
	}
	if st := eng.BindState(); st.Held {
		return fmt.Sprintf("engagement %d is on hold: %s", eng.ID, st.HoldReason)
	}
	return ""
}

type discoverySpec struct {
	Profile string `json:"profile"`
}

func (s *Scheduler) runDiscovery(ctx context.Context, job pgdb.ScheduledJob) (string, string, json.RawMessage) {
	if s.sweeper == nil {
		return pgdb.JobRunError, "discovery sweeper not configured", nil
	}
	if job.EngagementID == nil {
		return pgdb.JobRunError, "discovery job requires an engagement_id", nil
	}

	var spec discoverySpec
	if err := unmarshalSpec(job.Spec, &spec); err != nil {
		return pgdb.JobRunError, "invalid discovery spec: " + err.Error(), nil
	}
	if spec.Profile == "" {
		spec.Profile = "quick"
	}

	res, err := s.sweeper.Sweep(ctx, *job.EngagementID, spec.Profile)
	output := marshalOutput(res)
	if err != nil {
		return pgdb.JobRunError, fmt.Sprintf("discovery %q failed: %s", spec.Profile, err.Error()), output
	}

	status := pgdb.JobRunOK
	if res.StepErrors > 0 {
		if res.StepsRun > 0 && res.StepErrors == res.StepsRun {
			status = pgdb.JobRunError
		} else {
			status = pgdb.JobRunPartial
		}
	}
	summary := fmt.Sprintf("discovery %q: %d hosts, %d services across %d targets (%d step errors)",
		spec.Profile, res.HostsFound, res.ServicesFound, res.TargetsScanned, res.StepErrors)
	return status, summary, output
}

type playbookStep struct {
	Tool string                 `json:"tool"`
	Args map[string]interface{} `json:"args"`
}

type playbookSpec struct {
	Steps           []playbookStep `json:"steps"`
	ContinueOnError bool           `json:"continue_on_error"`
}

type playbookStepResult struct {
	Tool    string `json:"tool"`
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Output  string `json:"output,omitempty"`
	Skipped bool   `json:"skipped,omitempty"`
}

func (s *Scheduler) runPlaybook(ctx context.Context, job pgdb.ScheduledJob) (string, string, json.RawMessage) {
	if s.server == nil {
		return pgdb.JobRunError, "mcp server not configured", nil
	}

	var spec playbookSpec
	if err := unmarshalSpec(job.Spec, &spec); err != nil {
		return pgdb.JobRunError, "invalid playbook spec: " + err.Error(), nil
	}
	if len(spec.Steps) == 0 {
		return pgdb.JobRunError, "playbook has no steps", nil
	}
	if job.EngagementID != nil {
		bound, err := s.bindEngagement(ctx, *job.EngagementID)
		if err != nil {
			return pgdb.JobRunError, err.Error(), nil
		}
		ctx = bound
	}

	results := make([]playbookStepResult, 0, len(spec.Steps))
	ok, failed := 0, 0
	stopped := false

	for _, st := range spec.Steps {
		if stopped {
			results = append(results, playbookStepResult{Tool: st.Tool, Skipped: true})
			continue
		}
		if strings.TrimSpace(st.Tool) == "" {
			failed++
			results = append(results, playbookStepResult{Tool: st.Tool, Error: "empty tool name"})
			if !spec.ContinueOnError {
				stopped = true
			}
			continue
		}

		result, _, callErr := s.server.CallTool(ctx, st.Tool, st.Args)
		raw := resultText(result)
		sr := playbookStepResult{Tool: st.Tool, Output: excerpt(raw, 600)}
		switch {
		case callErr != nil:
			sr.Error = callErr.Error()
			failed++
		case result != nil && result.IsError:
			sr.Error = firstLine(raw)
			if sr.Error == "" {
				sr.Error = "tool returned an error result"
			}
			failed++
		default:
			sr.OK = true
			ok++
		}
		results = append(results, sr)

		if sr.Error != "" && !spec.ContinueOnError {
			stopped = true
		}
	}

	output := marshalOutput(map[string]interface{}{
		"steps_total": len(spec.Steps),
		"steps_ok":    ok,
		"steps_error": failed,
		"stopped":     stopped,
		"results":     results,
	})

	var status string
	switch {
	case failed == 0:
		status = pgdb.JobRunOK
	case ok == 0:
		status = pgdb.JobRunError
	default:
		status = pgdb.JobRunPartial
	}
	summary := fmt.Sprintf("playbook: %d/%d steps ok, %d failed", ok, len(spec.Steps), failed)
	return status, summary, output
}

type triggerSpec struct {
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers"`
}

// bindEngagement binds a job's engagement onto ctx. It fails closed: a job
// whose engagement can't be loaded or whose scope doesn't parse doesn't run,
// rather than running its steps unscoped.
func (s *Scheduler) bindEngagement(ctx context.Context, engagementID int64) (context.Context, error) {
	if s.engagements == nil {
		return ctx, fmt.Errorf("engagement %d: engagements store not configured", engagementID)
	}
	eng, err := s.engagements.Get(ctx, engagementID)
	if err != nil {
		return ctx, fmt.Errorf("load engagement %d: %w", engagementID, err)
	}
	return sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, eng.BindState())
}

func (s *Scheduler) runTrigger(ctx context.Context, job pgdb.ScheduledJob) (string, string, json.RawMessage) {
	var spec triggerSpec
	if err := unmarshalSpec(job.Spec, &spec); err != nil {
		return pgdb.JobRunError, "invalid trigger spec: " + err.Error(), nil
	}
	if strings.TrimSpace(spec.URL) == "" {
		return pgdb.JobRunError, "trigger job requires a url", nil
	}

	envelope := map[string]interface{}{
		"engagement_id": job.EngagementID,
		"job_id":        job.ID,
		"job_name":      job.Name,
		"fired_at":      time.Now().UTC().Format(time.RFC3339),
	}
	body, err := json.Marshal(envelope)
	if err != nil {
		return pgdb.JobRunError, "encode trigger body: " + err.Error(), nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, spec.URL, bytes.NewReader(body))
	if err != nil {
		return pgdb.JobRunError, "build trigger request: " + err.Error(), nil
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range spec.Headers {
		req.Header.Set(k, v)
	}

	client, err := s.triggerClient(spec.URL)
	if err != nil {
		return pgdb.JobRunError, "trigger URL refused: " + err.Error(), nil
	}
	resp, err := client.Do(req)
	if err != nil {
		return pgdb.JobRunError, "trigger POST failed: " + err.Error(), nil
	}
	defer resp.Body.Close()

	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	output := marshalOutput(map[string]interface{}{
		"url":           spec.URL,
		"status_code":   resp.StatusCode,
		"response_body": excerpt(string(respBody), 1000),
	})

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return pgdb.JobRunError, fmt.Sprintf("trigger %s returned HTTP %d", spec.URL, resp.StatusCode), output
	}
	return pgdb.JobRunOK, fmt.Sprintf("trigger %s returned HTTP %d", spec.URL, resp.StatusCode), output
}

func (s *Scheduler) publish(job pgdb.ScheduledJob, runStatus, summary string, dur time.Duration) {
	if s.bus == nil {
		return
	}
	evStatus := events.StatusCompleted
	if runStatus == pgdb.JobRunError {
		evStatus = events.StatusFailed
	}
	var engagementID int64
	if job.EngagementID != nil {
		engagementID = *job.EngagementID
	}
	s.bus.Publish(events.ActivityEvent{
		Type:         events.TypeScheduledJobRun,
		Source:       events.SourceSystem,
		Status:       evStatus,
		ToolName:     "scheduler",
		EngagementID: engagementID,
		DurationMS:   dur.Milliseconds(),
		Payload: map[string]any{
			"job_id":     job.ID,
			"job_name":   job.Name,
			"kind":       job.Kind,
			"run_status": runStatus,
			"summary":    summary,
		},
	})
}

func (s *Scheduler) nextRun(jobID int64) *time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cron == nil {
		return nil
	}
	eid, ok := s.entries[jobID]
	if !ok {
		return nil
	}
	e := s.cron.Entry(eid)
	if e.Next.IsZero() {
		return nil
	}
	n := e.Next
	return &n
}

func unmarshalSpec(raw json.RawMessage, out interface{}) error {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func marshalOutput(v interface{}) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

func resultText(r *toolapi.ToolResult) string {
	if r == nil {
		return ""
	}
	var b strings.Builder
	for _, c := range r.Content {
		b.WriteString(c.Text)
	}
	return b.String()
}

// excerpt shortens s to at most n bytes without splitting a character.
func excerpt(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// triggerClient returns the client pinned to a trigger job's URL. Trigger URLs
// are operator-configured endpoints, so they go out under the Infra policy.
func (s *Scheduler) triggerClient(rawURL string) (*http.Client, error) {
	s.clMu.Lock()
	defer s.clMu.Unlock()
	if c, ok := s.clients[rawURL]; ok {
		return c, nil
	}
	c, err := s.egress.InfraClient(rawURL, egress.Timeout(30*time.Second), egress.Purpose("scheduler"))
	if err != nil {
		return nil, err
	}
	s.clients[rawURL] = c
	return c, nil
}
