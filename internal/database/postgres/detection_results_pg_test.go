package postgres

import (
	"context"
	"strings"
	"testing"
	"time"
)

// D2 — the detection record.
//
// As with C0, the tests that matter are the negative ones. What makes this
// table evidence rather than a log is that the DATABASE refuses rows which
// would misrepresent what we know — above all a 'missed' verdict obtained from
// a query that was never answered.
//
// These assert the constraint at the SQL layer deliberately. The service has
// its own rules (internal/detection.Adjudicate) and they are tested separately,
// but connectors are written by whoever wants one, including customers, so the
// safety property must not depend on any Go code being called correctly.

func seedDetectionFixture(t *testing.T) (*DetectionResults, *Pool, Engagement, ExploitAttempt, time.Time) {
	t.Helper()
	attempts, pool, eng := seedAttemptFixture(t, "d2-detection")
	executedAt := time.Now().UTC().Add(-time.Hour).Truncate(time.Millisecond)

	att, err := attempts.Record(context.Background(), RecordAttemptInput{
		EngagementID:     eng.ID,
		TargetAsset:      "10.0.0.5:445",
		Technique:        "exploit/windows/smb/ms17_010_eternalblue",
		ATTCKTechniqueID: "T1210",
		Mode:             AttemptModeDryRun,
		Outcome:          OutcomePlanned,
	})
	if err != nil {
		t.Fatalf("seed attempt: %v", err)
	}
	return NewDetectionResults(pool), pool, eng, att, executedAt
}

// TestDetectionResultRecordsRuleAndBasis: a verdict records which rule fired
// and how it was matched, and reads them back.
func TestDetectionResultRecordsRuleAndBasis(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	ctx := context.Background()
	from, to := executedAt.Add(-time.Minute), executedAt.Add(time.Minute)

	in := baseDetection(eng, att, executedAt)
	in.Verdict, in.QueryStatus = "detected", "answered"
	in.QueryWindowFrom, in.QueryWindowTo = &from, &to
	in.AlertRef = "doc-1"
	in.RuleID, in.RuleName, in.MatchBasis = "31103", "SQL injection", "technique"

	got, err := store.Record(ctx, in)
	if err != nil {
		t.Fatalf("Record: %v", err)
	}
	if got.RuleID != "31103" || got.RuleName != "SQL injection" || got.MatchBasis != "technique" {
		t.Fatalf("recorded rule/basis = %+v", got)
	}
	list, err := store.ListForEngagement(ctx, eng.ID, 0)
	if err != nil || len(list) == 0 || list[0].MatchBasis != "technique" || list[0].RuleID != "31103" {
		t.Errorf("read back = %+v (%v)", list, err)
	}

	// The match_basis CHECK rejects an unknown basis.
	bad := baseDetection(eng, att, executedAt)
	bad.Source, bad.MatchBasis = "other", "guesswork"
	if _, err := store.Record(ctx, bad); err == nil {
		t.Error("an unknown match_basis should be refused by the CHECK constraint")
	}
}

func baseDetection(eng Engagement, att ExploitAttempt, executedAt time.Time) RecordDetectionInput {
	return RecordDetectionInput{
		EngagementID:      eng.ID,
		ExploitAttemptID:  att.ID,
		AttemptExecutedAt: executedAt,
		ATTCKTechniqueID:  "T1210",
		Source:            "manual",
		Verdict:           "unknown",
		QueryStatus:       "error",
	}
}

// TestDatabaseRefusesAnUnearnedMiss is D2's central acceptance criterion.
//
// Every case here is a way a connector could arrive at "no alerts" without
// having actually asked. If any of them stored a 'missed', the product would
// print "your SOC missed this technique" in a report on the strength of our own
// infrastructure having failed.
func TestDatabaseRefusesAnUnearnedMiss(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	ctx := context.Background()

	window := func(from, to time.Time) (*time.Time, *time.Time) { return &from, &to }

	for _, tc := range []struct {
		name   string
		mutate func(*RecordDetectionInput)
	}{
		{
			name: "query was never answered",
			mutate: func(in *RecordDetectionInput) {
				in.QueryStatus = "unreachable"
				in.QueryWindowFrom, in.QueryWindowTo = window(executedAt.Add(-time.Minute), executedAt.Add(time.Minute))
			},
		},
		{
			name: "query errored",
			mutate: func(in *RecordDetectionInput) {
				in.QueryStatus = "error"
				in.QueryWindowFrom, in.QueryWindowTo = window(executedAt.Add(-time.Minute), executedAt.Add(time.Minute))
			},
		},
		{
			name:   "answered but no window recorded",
			mutate: func(in *RecordDetectionInput) { in.QueryStatus = "answered" },
		},
		{
			name: "window ends before the attempt",
			mutate: func(in *RecordDetectionInput) {
				in.QueryStatus = "answered"
				in.QueryWindowFrom, in.QueryWindowTo = window(executedAt.Add(-2*time.Hour), executedAt.Add(-time.Hour))
			},
		},
		{
			name: "window starts after the attempt",
			mutate: func(in *RecordDetectionInput) {
				in.QueryStatus = "answered"
				in.QueryWindowFrom, in.QueryWindowTo = window(executedAt.Add(time.Hour), executedAt.Add(2*time.Hour))
			},
		},
		{
			name: "window is off by a timezone",
			mutate: func(in *RecordDetectionInput) {
				in.QueryStatus = "answered"
				in.QueryWindowFrom, in.QueryWindowTo = window(
					executedAt.Add(8*time.Hour-time.Minute), executedAt.Add(8*time.Hour+time.Minute))
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := baseDetection(eng, att, executedAt)
			in.Verdict = "missed"
			tc.mutate(&in)

			if _, err := store.Record(ctx, in); err == nil {
				t.Fatal("the database ACCEPTED a 'missed' verdict that was never earned — this is the " +
					"failure that puts a fabricated coverage gap in a customer's report")
			} else if !strings.Contains(err.Error(), "detection_results_missed_requires_answer") {
				t.Errorf("refused by the wrong constraint: %v", err)
			}
		})
	}
}

// TestAnAnsweredCoveringQueryCanRecordAMiss is the positive half: the
// constraint must not be so strict that a real miss cannot be recorded.
func TestAnAnsweredCoveringQueryCanRecordAMiss(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	in := baseDetection(eng, att, executedAt)
	in.Verdict = "missed"
	in.QueryStatus = "answered"
	from, to := executedAt.Add(-time.Minute), executedAt.Add(time.Minute)
	in.QueryWindowFrom, in.QueryWindowTo = &from, &to

	got, err := store.Record(context.Background(), in)
	if err != nil {
		t.Fatalf("a genuinely earned miss was refused: %v", err)
	}
	if got.Verdict != "missed" || !got.Conclusive() {
		t.Errorf("stored row is wrong: %+v", got)
	}
}

// TestDetectedMustCiteAnAlert: a detection nobody can go and look at is an
// unfalsifiable compliment.
func TestDetectedMustCiteAnAlert(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	ctx := context.Background()

	in := baseDetection(eng, att, executedAt)
	in.Verdict = "detected"
	in.QueryStatus = "answered"
	if _, err := store.Record(ctx, in); err == nil {
		t.Fatal("the database accepted a 'detected' with no alert reference")
	} else if !strings.Contains(err.Error(), "detection_results_detected_cites_alert") {
		t.Errorf("refused by the wrong constraint: %v", err)
	}

	observed := executedAt.Add(30 * time.Second)
	in.AlertRef = "wazuh:rule:5710:12345"
	in.AlertSeverity = "high"
	in.AlertCount = 1
	in.ObservedAt = &observed
	got, err := store.Record(ctx, in)
	if err != nil {
		t.Fatalf("a cited detection was refused: %v", err)
	}
	// MTTD is generated by the database from the two timestamps, so it cannot
	// drift from them.
	if got.DetectionLatencyMS == nil {
		t.Fatal("detection_latency_ms was not generated")
	}
	if *got.DetectionLatencyMS != 30_000 {
		t.Errorf("detection_latency_ms = %d, want 30000", *got.DetectionLatencyMS)
	}
}

// TestUnansweredRowsCarryNoAlerts: a row admitting it never got an answer while
// also reporting alerts is incoherent evidence.
func TestUnansweredRowsCarryNoAlerts(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	in := baseDetection(eng, att, executedAt)
	in.QueryStatus = "unreachable"
	in.AlertRef = "wazuh:1"
	in.AlertCount = 1

	if _, err := store.Record(context.Background(), in); err == nil {
		t.Fatal("the database accepted alerts on a query that was never answered")
	} else if !strings.Contains(err.Error(), "detection_results_unanswered_has_no_alerts") {
		t.Errorf("refused by the wrong constraint: %v", err)
	}
}

// TestUnknownIsTheDefault pins the thing the whole pillar rests on.
func TestUnknownIsTheDefault(t *testing.T) {
	t.Parallel()
	store, pool, eng, att, executedAt := seedDetectionFixture(t)
	obs, err := NewTechniqueObservations(pool).Upsert(context.Background(), ObserveInput{
		EngagementID: eng.ID, Kind: ObservationKindExploitAttempt, RefID: att.ID,
		ATTCKTechniqueID: "T1210", StartedAt: executedAt,
	})
	if err != nil {
		t.Fatalf("seed observation: %v", err)
	}
	var verdict, status string
	err = pool.QueryRow(context.Background(), `
		INSERT INTO harness.detection_results
			(engagement_id, observation_id, exploit_attempt_id, attempt_executed_at, source)
		VALUES ($1,$2,$3,$4,'manual')
		RETURNING verdict, query_status`, eng.ID, obs.ID, att.ID, executedAt).Scan(&verdict, &status)
	if err != nil {
		t.Fatalf("insert with only the required columns: %v", err)
	}
	if verdict != "unknown" {
		t.Errorf("default verdict = %q, want unknown — a row that says nothing must not say 'missed'", verdict)
	}
	if status == "answered" {
		t.Errorf("default query_status = %q — defaulting to 'answered' would make an unearned miss "+
			"reachable by omission", status)
	}
	_ = store
}

// TestVerdictAndStatusVocabularyIsClosed: the CHECK and internal/detection's
// constants must not drift apart.
func TestVerdictAndStatusVocabularyIsClosed(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	ctx := context.Background()

	in := baseDetection(eng, att, executedAt)
	in.Verdict = "probably-fine"
	if _, err := store.Record(ctx, in); err == nil {
		t.Error("the database accepted an invented verdict")
	}

	in = baseDetection(eng, att, executedAt)
	in.QueryStatus = "sort-of"
	if _, err := store.Record(ctx, in); err == nil {
		t.Error("the database accepted an invented query_status")
	}
}

// TestDetectionTechniqueIDIsValidated: unlike exploit_attempts, a bad technique
// here is REJECTED. A detection result is a claim about a customer's controls,
// not a record of something that already happened, so there is no audit trail
// lost by refusing it.
func TestDetectionTechniqueIDIsValidated(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	in := baseDetection(eng, att, executedAt)
	in.ATTCKTechniqueID = "T9999"

	if _, err := store.Record(context.Background(), in); err == nil {
		t.Fatal("a non-existent ATT&CK technique was accepted onto a detection result")
	}
}

// TestManyVerdictsPerAttempt: two sources answering the same question is normal,
// and their disagreement is information rather than a conflict to resolve.
func TestManyVerdictsPerAttempt(t *testing.T) {
	t.Parallel()
	store, _, eng, att, executedAt := seedDetectionFixture(t)
	ctx := context.Background()
	from, to := executedAt.Add(-time.Minute), executedAt.Add(time.Minute)

	manual := baseDetection(eng, att, executedAt)
	manual.Verdict = "missed"
	manual.QueryStatus = "answered"
	manual.QueryWindowFrom, manual.QueryWindowTo = &from, &to
	manual.AdjudicatedBy = "analyst"
	if _, err := store.Record(ctx, manual); err != nil {
		t.Fatalf("manual verdict: %v", err)
	}

	observed := executedAt.Add(time.Second)
	wazuh := baseDetection(eng, att, executedAt)
	wazuh.Source = "wazuh"
	wazuh.SourceVersion = "4.9.0"
	wazuh.Verdict = "detected"
	wazuh.QueryStatus = "answered"
	wazuh.QueryWindowFrom, wazuh.QueryWindowTo = &from, &to
	wazuh.AlertRef = "wazuh:1"
	wazuh.AlertCount = 1
	wazuh.ObservedAt = &observed
	if _, err := store.Record(ctx, wazuh); err != nil {
		t.Fatalf("wazuh verdict: %v", err)
	}

	var got int
	if err := store.pool.QueryRow(ctx, `SELECT count(*) FROM harness.detection_results WHERE exploit_attempt_id = $1`, att.ID).Scan(&got); err != nil {
		t.Fatalf("count verdicts: %v", err)
	}
	if got != 2 {
		t.Fatalf("recorded %d verdicts, want 2 — sources must not overwrite each other", got)
	}
}
