package detection

import (
	"context"
	"errors"
	"testing"
	"time"
)

var attemptAt = time.Date(2026, 8, 30, 12, 0, 0, 0, time.UTC)

func query() Query {
	return Query{
		Asset:             "10.0.0.5",
		ATTCKTechniqueID:  "T1190",
		From:              attemptAt.Add(-5 * time.Minute),
		To:                attemptAt.Add(5 * time.Minute),
		AttemptExecutedAt: attemptAt,
	}
}

// TestNothingButAnAnsweredQueryCanYieldMissed is the single most important test
// in the detection layer.
//
// Every one of these cases is a way the real world says "I could not tell you",
// and every one of them would, if mishandled, appear in a customer's report as
// "your SOC missed this technique" — on our evidence, about a person's job.
func TestNothingButAnAnsweredQueryCanYieldMissed(t *testing.T) {
	for _, tc := range []struct {
		name string
		ans  Answer
		err  error
	}{
		{
			name: "transport error",
			ans:  Answer{},
			err:  errors.New("dial tcp 192.0.2.10:55000: connect: connection refused"),
		},
		{
			name: "source reports unreachable",
			ans:  Answer{Status: QueryUnreachable, Err: "manager down"},
		},
		{
			name: "source reports an error",
			ans:  Answer{Status: QueryError, Err: "401 unauthorized"},
		},
		{
			name: "source did not say what window it covered",
			ans:  Answer{Status: QueryAnswered},
		},
		{
			name: "covered window ENDS before the attempt",
			ans: Answer{
				Status:      QueryAnswered,
				CoveredFrom: attemptAt.Add(-2 * time.Hour),
				CoveredTo:   attemptAt.Add(-1 * time.Hour),
			},
		},
		{
			name: "covered window STARTS after the attempt",
			ans: Answer{
				Status:      QueryAnswered,
				CoveredFrom: attemptAt.Add(time.Hour),
				CoveredTo:   attemptAt.Add(2 * time.Hour),
			},
		},
		{
			// The timezone bug the work order calls out by name: an eight-hour
			// offset looks like a perfectly well-formed window.
			name: "window is off by a timezone",
			ans: Answer{
				Status:      QueryAnswered,
				CoveredFrom: attemptAt.Add(8*time.Hour - 5*time.Minute),
				CoveredTo:   attemptAt.Add(8*time.Hour + 5*time.Minute),
			},
		},
		{
			name: "only the start of the window is known",
			ans: Answer{
				Status:      QueryAnswered,
				CoveredFrom: attemptAt.Add(-time.Minute),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Adjudicate(query(), tc.ans, tc.err)
			if got.Verdict == VerdictMissed {
				t.Fatalf("produced 'missed' — this manufactures a coverage gap out of our own "+
					"failure to ask. reason: %s", got.Reason)
			}
			if got.Verdict != VerdictUnknown {
				t.Errorf("verdict = %q, want %q", got.Verdict, VerdictUnknown)
			}
			if got.Reason == "" {
				t.Error("an unknown verdict with no reason is unreadable to an analyst")
			}
			// A row that admits it was never answered must not also carry alerts;
			// migration 0031 refuses that combination outright.
			if got.QueryStatus != QueryAnswered {
				if got.AlertCount != 0 || got.AlertRef != "" || !got.ObservedAt.IsZero() {
					t.Errorf("unanswered result carries alert data: %+v", got)
				}
			}
		})
	}
}

func TestAnsweredAndCoveringYieldsMissed(t *testing.T) {
	got := Adjudicate(query(), Answer{
		Status:      QueryAnswered,
		CoveredFrom: attemptAt.Add(-time.Minute),
		CoveredTo:   attemptAt.Add(time.Minute),
	}, nil)
	if got.Verdict != VerdictMissed {
		t.Fatalf("verdict = %q, want missed — a source that WAS queried over a covering window and "+
			"found nothing is the one honest miss", got.Verdict)
	}
	if got.QueryStatus != QueryAnswered {
		t.Errorf("query_status = %q, want answered", got.QueryStatus)
	}
	if got.WindowFrom.IsZero() || got.WindowTo.IsZero() {
		t.Error("a miss must retain the window that justifies it")
	}
}

func TestDetectedRequiresACitableAlert(t *testing.T) {
	base := Answer{
		Status:      QueryAnswered,
		CoveredFrom: attemptAt.Add(-time.Minute),
		CoveredTo:   attemptAt.Add(time.Minute),
	}

	t.Run("exact correlation with a ref", func(t *testing.T) {
		ans := base
		ans.Alerts = []Alert{{Ref: "wazuh:12345", Severity: "high", ObservedAt: attemptAt.Add(20 * time.Second), Exact: true}}
		got := Adjudicate(query(), ans, nil)
		if got.Verdict != VerdictDetected {
			t.Fatalf("verdict = %q, want detected", got.Verdict)
		}
		if got.AlertRef == "" {
			t.Error("a detected verdict with no alert_ref will be refused by the database")
		}
	})

	t.Run("no ref downgrades to partial", func(t *testing.T) {
		ans := base
		ans.Alerts = []Alert{{Severity: "high", ObservedAt: attemptAt, Exact: true}}
		got := Adjudicate(query(), ans, nil)
		if got.Verdict != VerdictPartial {
			t.Errorf("verdict = %q, want partial — an uncitable detection must not be claimed", got.Verdict)
		}
	})

	t.Run("time-and-host only downgrades to partial", func(t *testing.T) {
		ans := base
		ans.Alerts = []Alert{{Ref: "wazuh:9", ObservedAt: attemptAt, Exact: false}}
		got := Adjudicate(query(), ans, nil)
		if got.Verdict != VerdictPartial {
			t.Errorf("verdict = %q, want partial — ambient noise on the right host at the right time "+
				"is not evidence that our technique was detected", got.Verdict)
		}
	})
}

// TestMTTDUsesTheEarliestAlert: a defender is credited with how fast they saw
// it, not how long the noise continued.
func TestMTTDUsesTheEarliestAlert(t *testing.T) {
	ans := Answer{
		Status:      QueryAnswered,
		CoveredFrom: attemptAt.Add(-time.Minute),
		CoveredTo:   attemptAt.Add(10 * time.Minute),
		Alerts: []Alert{
			{Ref: "late", ObservedAt: attemptAt.Add(5 * time.Minute), Exact: true},
			{Ref: "first", ObservedAt: attemptAt.Add(30 * time.Second), Exact: true},
			{Ref: "middle", ObservedAt: attemptAt.Add(2 * time.Minute), Exact: true},
		},
	}
	got := Adjudicate(query(), ans, nil)
	if got.AlertRef != "first" {
		t.Errorf("alert_ref = %q, want the earliest alert", got.AlertRef)
	}
	if got.AlertCount != 3 {
		t.Errorf("alert_count = %d, want 3", got.AlertCount)
	}
	if !got.ObservedAt.Equal(attemptAt.Add(30 * time.Second)) {
		t.Errorf("observed_at = %s, want the earliest", got.ObservedAt)
	}
}

// TestBoundaryIsInclusive: an attempt exactly at the window edge is covered.
// Off-by-one here silently converts real misses into unknowns and vice versa.
func TestBoundaryIsInclusive(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to time.Time
	}{
		{"attempt at window start", attemptAt, attemptAt.Add(time.Minute)},
		{"attempt at window end", attemptAt.Add(-time.Minute), attemptAt},
		{"zero-width window at the attempt", attemptAt, attemptAt},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Adjudicate(query(), Answer{Status: QueryAnswered, CoveredFrom: tc.from, CoveredTo: tc.to}, nil)
			if got.Verdict != VerdictMissed {
				t.Errorf("verdict = %q, want missed — the boundary is inclusive: %s", got.Verdict, got.Reason)
			}
		})
	}
}

// --- the manual source ---------------------------------------------------

func TestManualSourceSatisfiesTheConstraintTrivially(t *testing.T) {
	ctx := context.Background()

	t.Run("analyst reports nothing fired", func(t *testing.T) {
		m := Manual{Adjudication: ManualAdjudication{Detected: false, By: "analyst"}}
		ans, err := m.Query(ctx, query())
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		got := Adjudicate(query(), ans, err)
		if got.Verdict != VerdictMissed {
			t.Errorf("verdict = %q, want missed — a person looked, which is exactly the evidence "+
				"the constraint asks for", got.Verdict)
		}
	})

	t.Run("analyst reports a detection", func(t *testing.T) {
		m := Manual{Adjudication: ManualAdjudication{
			Detected: true, AlertRef: "splunk:notable:88", Severity: "high",
			ObservedAt: attemptAt.Add(time.Minute), By: "analyst",
		}}
		ans, err := m.Query(ctx, query())
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		got := Adjudicate(query(), ans, err)
		if got.Verdict != VerdictDetected {
			t.Errorf("verdict = %q, want detected", got.Verdict)
		}
		if got.AlertRef != "splunk:notable:88" {
			t.Errorf("alert_ref = %q", got.AlertRef)
		}
	})

	t.Run("a detection with no reference is refused, not downgraded", func(t *testing.T) {
		m := Manual{Adjudication: ManualAdjudication{Detected: true, By: "analyst"}}
		_, err := m.Query(ctx, query())
		if !errors.Is(err, ErrManualNeedsAlertRef) {
			t.Fatalf("err = %v, want ErrManualNeedsAlertRef — a human can go and fetch the reference", err)
		}
	})

	t.Run("a hedged call becomes partial", func(t *testing.T) {
		m := Manual{Adjudication: ManualAdjudication{
			Detected: true, AlertRef: "siem:1", Ambiguous: true, By: "analyst",
		}}
		ans, err := m.Query(ctx, query())
		if err != nil {
			t.Fatalf("Query: %v", err)
		}
		if got := Adjudicate(query(), ans, err); got.Verdict != VerdictPartial {
			t.Errorf("verdict = %q, want partial", got.Verdict)
		}
	})
}

// TestAdjudicateIsPure guards the property that makes the safety rules
// exhaustively testable: no clock, no I/O, same inputs same answer.
func TestAdjudicateIsPure(t *testing.T) {
	ans := Answer{
		Status: QueryAnswered, CoveredFrom: attemptAt.Add(-time.Minute), CoveredTo: attemptAt.Add(time.Minute),
		Alerts: []Alert{{Ref: "a", ObservedAt: attemptAt, Exact: true}},
	}
	first := Adjudicate(query(), ans, nil)
	for range 5 {
		if got := Adjudicate(query(), ans, nil); got != first {
			t.Fatalf("Adjudicate is not deterministic: %+v vs %+v", got, first)
		}
	}
}

func TestAdjudicateTransportErrorIsUnknown(t *testing.T) {
	res := Adjudicate(query(), Answer{Status: QueryAnswered}, errors.New("connection reset"))
	if res.Verdict != VerdictUnknown || res.QueryStatus != QueryUnreachable || res.QueryError != "connection reset" {
		t.Errorf("got verdict=%q status=%q err=%q", res.Verdict, res.QueryStatus, res.QueryError)
	}
}

func TestAdjudicateUnansweredDefaultsStatusAndError(t *testing.T) {
	res := Adjudicate(query(), Answer{}, nil)
	if res.Verdict != VerdictUnknown || res.QueryStatus != QueryError {
		t.Errorf("verdict=%q status=%q, want unknown/error", res.Verdict, res.QueryStatus)
	}
	if res.QueryError == "" || res.Reason == "" {
		t.Errorf("empty status must carry a default error and reason: %+v", res)
	}
}
