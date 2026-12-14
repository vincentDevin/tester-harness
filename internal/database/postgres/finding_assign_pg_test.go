package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/findings"
)

func strp(s string) *string { return &s }

func TestChangeFindingAssigns(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, _, id := triageFinding(t)
	before, _ := engs.GetFinding(ctx, id)

	evs, err := engs.ChangeFinding(ctx, id, FindingChange{Owner: strp(" Web team "), DueDate: strp("2030-01-31"), By: "alice", Note: "sprint 4"})
	if err != nil || len(evs) != 2 {
		t.Fatalf("assign = %+v, %v", evs, err)
	}
	if o, d := evs[0], evs[1]; o.Kind != FindingEventOwnerChanged || o.FromValue != "" || o.ToValue != "Web team" ||
		d.Kind != FindingEventDueChanged || d.ToValue != "2030-01-31" || o.FromStatus != findings.Open || o.ToStatus != findings.Open ||
		o.ActorKind != findings.ActorOperator || o.Actor != "alice" || o.Note != "sprint 4" {
		t.Fatalf("events = %+v", evs)
	}
	f, _ := engs.GetFinding(ctx, id)
	if f.Owner != "Web team" || f.DueDate == nil || f.DueDate.Format(time.DateOnly) != "2030-01-31" || f.UpdatedAt.Before(before.UpdatedAt) {
		t.Fatalf("finding = %+v", f)
	}

	// Setting what is already set records nothing.
	if evs, err := engs.ChangeFinding(ctx, id, FindingChange{Owner: strp("Web team"), DueDate: strp("2030-01-31"), By: "alice"}); err != nil || len(evs) != 0 {
		t.Fatalf("no-op assign = %+v, %v", evs, err)
	}

	// A status move and an assignment together: the move first, and the
	// assignment records the status it left the finding in.
	evs, err = engs.ChangeFinding(ctx, id, FindingChange{Status: findings.Confirmed, Owner: strp(""), By: "bob"})
	if err != nil || len(evs) != 2 || evs[0].Kind != FindingEventStatusChanged || evs[1].Kind != FindingEventOwnerChanged ||
		evs[1].FromValue != "Web team" || evs[1].ToValue != "" || evs[1].FromStatus != findings.Confirmed {
		t.Fatalf("move and clear = %+v, %v", evs, err)
	}
	if f, _ := engs.GetFinding(ctx, id); f.Owner != "" || f.Status != findings.Confirmed {
		t.Fatalf("after clear = %+v", f)
	}

	// A refused move takes the assignment with it.
	if _, err := engs.ChangeFinding(ctx, id, FindingChange{Status: "bogus", Owner: strp("Ops"), By: "bob"}); !errors.Is(err, ErrTriageRefused) {
		t.Fatalf("bogus move = %v", err)
	}
	if f, _ := engs.GetFinding(ctx, id); f.Owner != "" {
		t.Fatalf("a refused change set the owner to %q", f.Owner)
	}

	hist, err := engs.FindingEvents(ctx, id)
	if err != nil || len(hist) != 4 || hist[1].ToValue != "2030-01-31" || hist[3].FromValue != "Web team" {
		t.Fatalf("history = %+v, %v", hist, err)
	}
}

func TestChangeFindingSignatureRequired(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, _, id := triageFinding(t)
	if _, err := engs.ChangeFinding(ctx, id, FindingChange{Status: findings.FalsePositive, By: "alice", SignatureRequired: true}); !errors.Is(err, ErrSignatureRequired) {
		t.Fatalf("unsigned dismissal = %v", err)
	}
	if f, _ := engs.GetFinding(ctx, id); f.Status != findings.Open {
		t.Fatalf("a refused dismissal moved the finding to %q", f.Status)
	}
	// Other moves, and assignments, need no signature.
	if _, err := engs.ChangeFinding(ctx, id, FindingChange{Status: findings.Confirmed, Owner: strp("Ops"), By: "alice", SignatureRequired: true}); err != nil {
		t.Fatalf("confirm = %v", err)
	}
	// Without the requirement a typed dismissal goes through.
	if _, err := engs.ChangeFinding(ctx, id, FindingChange{Status: findings.FalsePositive, By: "alice"}); err != nil {
		t.Fatalf("typed dismissal = %v", err)
	}
}

func TestChangeFindingRefusesBadInput(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, _, id := triageFinding(t)
	for name, c := range map[string]FindingChange{
		"nobody":    {Owner: strp("Ops")},
		"nothing":   {By: "alice"},
		"long name": {Owner: strp(strings.Repeat("x", maxOwnerLen+1)), By: "alice"},
		"bad date":  {DueDate: strp("31/01/2030"), By: "alice"},
	} {
		if _, err := engs.ChangeFinding(ctx, id, c); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := engs.ChangeFinding(ctx, 999999, FindingChange{Owner: strp("Ops"), By: "alice"}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown finding = %v", err)
	}
	var nilEngs *Engagements
	if _, err := nilEngs.ChangeFinding(ctx, id, FindingChange{Owner: strp("Ops"), By: "alice"}); err == nil {
		t.Error("nil store accepted a change")
	}
}

func TestFindingFilterOwnerAndDue(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, pool, engID, id := triageFinding(t)
	var late, done int64
	for _, row := range []struct {
		fp, status string
		dst        *int64
	}{{"fp-late", findings.Open, &late}, {"fp-done", findings.Remediated, &done}} {
		if err := pool.QueryRow(ctx, `INSERT INTO harness.vulnerabilities (engagement_id, target_id, title, severity, fingerprint, status)
			SELECT id, target_id, 'XSS', 'medium', $2, $3 FROM harness.engagements WHERE id = $1 RETURNING id`, engID, row.fp, row.status).Scan(row.dst); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().AddDate(0, 0, -3).Format(time.DateOnly)
	for fid, c := range map[int64]FindingChange{
		id:   {Owner: strp("Web Team"), DueDate: strp("2099-01-01"), By: "alice"},
		late: {Owner: strp("ops"), DueDate: strp(past), By: "alice"},
		done: {DueDate: strp(past), By: "alice"},
	} {
		if _, err := engs.ChangeFinding(ctx, fid, c); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(f FindingFilter) []int64 {
		f.EngagementID = &engID
		got, _, err := engs.SearchFindings(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		out := []int64{}
		for _, x := range got {
			out = append(out, x.ID)
		}
		return out
	}
	dueBy := time.Now()
	for name, tc := range map[string]struct {
		f    FindingFilter
		want []int64
	}{
		"owner ignores case": {FindingFilter{Owner: "web team"}, []int64{id}},
		"due by":             {FindingFilter{DueBy: &dueBy}, []int64{done, late}},
		"overdue is active":  {FindingFilter{Overdue: true}, []int64{late}},
	} {
		got := ids(tc.f)
		if len(got) != len(tc.want) {
			t.Errorf("%s = %v, want %v", name, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%s = %v, want %v", name, got, tc.want)
				break
			}
		}
	}
}

func TestFindingShowsVerifiedFix(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, _, engID, id := triageFinding(t)
	if _, err := engs.Triage(ctx, id, TriageInput{To: findings.Remediated, ActorKind: findings.ActorOperator, Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	if f, _ := engs.GetFinding(ctx, id); f.FixVerifiedAt != nil {
		t.Fatal("a claimed fix shows as verified")
	}
	if _, err := engs.Triage(ctx, id, TriageInput{To: findings.Remediated, ActorKind: findings.ActorRetest, Actor: "retest:1", EngagementID: engID}); err != nil {
		t.Fatal(err)
	}
	if f, _ := engs.GetFinding(ctx, id); f.FixVerifiedAt == nil {
		t.Fatal("a verified fix does not show")
	}
}
