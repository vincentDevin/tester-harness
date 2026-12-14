package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/detection"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"

	"go.uber.org/zap"
)

// fakeSIEM answers every query with a fixed answer, standing in for Wazuh.
type fakeSIEM struct {
	ans detection.Answer
	err error
}

func (fakeSIEM) Name() string { return detection.SourceWazuh }

func (f fakeSIEM) Query(context.Context, detection.Query) (detection.Answer, error) {
	return f.ans, f.err
}

type adjudicationFixture struct {
	ctx          context.Context
	engID        int64
	authID       int64
	attempts     *pgdb.ExploitAttempts
	results      *pgdb.DetectionResults
	observations *pgdb.TechniqueObservations
	pool         *pgdb.Pool
}

func newAdjudicationFixture(t *testing.T) adjudicationFixture {
	t.Helper()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "adjudicate", Target: "app.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	// Executed attempts must cite an attested authorization.
	var authID int64
	if err := pool.QueryRow(ctx, `
		INSERT INTO harness.authorizations
			(title, client_name, document, document_sha256, size_bytes, attested_by, attested_at)
		VALUES ('engagement letter', 'Example Corp', '\x00'::bytea, $1, 1, 'operator', now())
		RETURNING id`, strings.Repeat("a", 64)).Scan(&authID); err != nil {
		t.Fatalf("seed authorization: %v", err)
	}
	return adjudicationFixture{ctx: ctx, engID: eng.ID, authID: authID, attempts: pgdb.NewExploitAttempts(pool),
		results: pgdb.NewDetectionResults(pool), observations: pgdb.NewTechniqueObservations(pool), pool: pool}
}

func (f adjudicationFixture) attempt(t *testing.T) int64 {
	t.Helper()
	att, err := f.attempts.Record(f.ctx, pgdb.RecordAttemptInput{
		EngagementID:     f.engID,
		TargetAsset:      "192.0.2.10:443",
		Technique:        "exploit/multi/http/example",
		Catalogue:        "metasploit",
		ATTCKTechniqueID: "T1190",
		Mode:             pgdb.AttemptModeExecuted,
		Outcome:          pgdb.OutcomeSucceeded,
		PredicateKind:    "session_opened",
		Operator:         "operator",
		AuthorizationID:  &f.authID,
	})
	if err != nil {
		t.Fatalf("record attempt: %v", err)
	}
	return att.ID
}

func (f adjudicationFixture) server(siem detection.Source) *mcp.Server {
	srv := mcp.NewServer(zap.NewNop())
	registerDetectionTools(detectionDeps{server: srv, attempts: f.attempts, results: f.results, observations: f.observations, siem: siem})
	return srv
}

func adjudicate(t *testing.T, srv *mcp.Server, args map[string]any) (pgdb.DetectionResult, string) {
	t.Helper()
	res, _, err := srv.CallTool(context.Background(), mcp.ToolAdjudicateAttempt, args)
	if err != nil {
		t.Fatalf("adjudicate_attempt: %v", err)
	}
	if res.IsError {
		return pgdb.DetectionResult{}, res.Content[0].Text
	}
	var out pgdb.DetectionResult
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("parse result %q: %v", res.Content[0].Text, err)
	}
	return out, ""
}

func TestAdjudicateAttemptManual(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	srv := f.server(nil)

	if _, msg := adjudicate(t, srv, map[string]any{"attempt_id": f.attempt(t), "detected": true}); !strings.Contains(msg, "alert") {
		t.Errorf("detected without alert_ref: error = %q, want it to ask for the alert", msg)
	}
	if _, msg := adjudicate(t, srv, map[string]any{"attempt_id": f.attempt(t)}); !strings.Contains(msg, "detected") {
		t.Errorf("manual without detected: error = %q, want it to require detected", msg)
	}
	if _, msg := adjudicate(t, srv, map[string]any{"attempt_id": f.attempt(t), "source": "wazuh"}); !strings.Contains(msg, "Wazuh") {
		t.Errorf("wazuh with none configured: error = %q", msg)
	}
	if _, msg := adjudicate(t, srv, map[string]any{"attempt_id": 999999, "detected": false}); msg == "" {
		t.Error("unknown attempt: want an error result")
	}

	missedID := f.attempt(t)
	missed, msg := adjudicate(t, srv, map[string]any{"attempt_id": missedID, "detected": false})
	if msg != "" || missed.Verdict != detection.VerdictMissed || missed.Source != detection.SourceManual {
		t.Errorf("manual not detected = (%s, %s, %q), want (missed, manual, no error)", missed.Verdict, missed.Source, msg)
	}
	caughtID := f.attempt(t)
	caught, msg := adjudicate(t, srv, map[string]any{"attempt_id": caughtID, "detected": true, "alert_ref": "rule-100200"})
	if msg != "" || caught.Verdict != detection.VerdictDetected || caught.AlertRef != "rule-100200" {
		t.Errorf("manual detected = (%s, %s, %q), want (detected, rule-100200, no error)", caught.Verdict, caught.AlertRef, msg)
	}

	stored, err := f.results.ListForEngagement(f.ctx, f.engID, 0)
	if err != nil {
		t.Fatalf("list detection results: %v", err)
	}
	verdicts := map[int64]string{}
	for _, r := range stored {
		verdicts[r.ExploitAttemptID] = r.Verdict
	}
	if verdicts[missedID] != detection.VerdictMissed || verdicts[caughtID] != detection.VerdictDetected {
		t.Errorf("stored verdicts = %v, want %d missed and %d detected", verdicts, missedID, caughtID)
	}
}

func TestAdjudicateAttemptSIEM(t *testing.T) {
	t.Parallel()
	f := newAdjudicationFixture(t)
	now := time.Now().UTC()

	down := f.server(fakeSIEM{ans: detection.Answer{Status: detection.QueryUnreachable, Err: "manager down"}})
	unknown, msg := adjudicate(t, down, map[string]any{"attempt_id": f.attempt(t)})
	if msg != "" || unknown.Source != detection.SourceWazuh || unknown.Verdict != detection.VerdictUnknown {
		t.Errorf("unreachable SIEM = (%s, %s, %q), want (wazuh, unknown) and never missed", unknown.Source, unknown.Verdict, msg)
	}

	up := f.server(fakeSIEM{ans: detection.Answer{
		Status:      detection.QueryAnswered,
		CoveredFrom: now.Add(-time.Hour),
		CoveredTo:   now.Add(time.Hour),
		Alerts:      []detection.Alert{{Ref: "alert-1", Severity: "high", ObservedAt: now, Exact: true}},
	}})
	hit, msg := adjudicate(t, up, map[string]any{"attempt_id": f.attempt(t)})
	if msg != "" || hit.Verdict != detection.VerdictDetected || hit.AlertRef != "alert-1" {
		t.Errorf("SIEM alert = (%s, %s, %q), want (detected, alert-1)", hit.Verdict, hit.AlertRef, msg)
	}

	// A configured SIEM is the default; manual stays available.
	manual, msg := adjudicate(t, up, map[string]any{"attempt_id": f.attempt(t), "source": "manual", "detected": false})
	if msg != "" || manual.Source != detection.SourceManual || manual.Verdict != detection.VerdictMissed {
		t.Errorf("explicit manual with SIEM configured = (%s, %s, %q)", manual.Source, manual.Verdict, msg)
	}
}
