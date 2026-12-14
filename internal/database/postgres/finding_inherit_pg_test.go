package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"tester-harness/internal/findings"
)

// Two engagements against one target, each able to record a finding.
func twoEngagements(t *testing.T) (*Engagements, int64, int64, uuid.NullUUID) {
	t.Helper()
	engs, _, _ := newEngagementsStore(t)
	ctx := context.Background()
	a, err := engs.Start(ctx, Engagement{Name: "q1", Target: "app.example.com", Scope: []byte(`{"allow_hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	b, err := engs.Start(ctx, Engagement{Name: "q2", Target: "app.example.com", Scope: []byte(`{"allow_hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	return engs, a.ID, b.ID, uuid.NullUUID{UUID: uuid.MustParse(a.TargetIDString()), Valid: true}
}

func record(t *testing.T, engs *Engagements, engID int64, target uuid.NullUUID, fp string) int64 {
	t.Helper()
	r, err := engs.RecordFindingOutcome(context.Background(), RecordFindingInput{EngagementID: engID, TargetID: target, Title: fp, Severity: "HIGH", Fingerprint: fp})
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

func TestDismissalsCarryOver(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, a, b, target := twoEngagements(t)
	triage := func(id int64, to, note string) {
		t.Helper()
		if _, err := engs.Triage(ctx, id, TriageInput{To: to, ActorKind: findings.ActorOperator, Actor: "alice", Note: note}); err != nil {
			t.Fatalf("triage %d → %s: %v", id, to, err)
		}
	}
	fp := record(t, engs, a, target, "fp-fp")
	triage(fp, findings.FalsePositive, "scanner banner, not a version")
	ar := record(t, engs, a, target, "fp-ar")
	if _, err := engs.Triage(ctx, ar, TriageInput{To: findings.AcceptedRisk, ActorKind: findings.ActorOperator, Actor: "alice"}); !errors.Is(err, ErrTriageRefused) {
		t.Errorf("an accepted risk without a reason = %v, want refused", err)
	}
	triage(ar, findings.AcceptedRisk, "compensating WAF rule")
	fixed := record(t, engs, a, target, "fp-fixed")
	triage(fixed, findings.Remediated, "")
	reopened := record(t, engs, a, target, "fp-reopened")
	triage(reopened, findings.FalsePositive, "thought so")
	triage(reopened, findings.Open, "it was real")

	source := map[string]int64{"fp-fp": fp, "fp-ar": ar}
	for fpr, want := range map[string]string{"fp-fp": findings.FalsePositive, "fp-ar": findings.AcceptedRisk, "fp-fixed": findings.Open, "fp-reopened": findings.Open} {
		id := record(t, engs, b, target, fpr)
		f, err := engs.GetFinding(ctx, id)
		if err != nil || f.Status != want {
			t.Errorf("%s in the next engagement = %q %v, want %q", fpr, f.Status, err, want)
			continue
		}
		evs, _ := engs.FindingEvents(ctx, id)
		if findings.Dismissed(want) {
			if len(evs) != 1 || evs[0].Kind != FindingEventInherited || !strings.Contains(evs[0].Note, "engagement #") ||
				evs[0].SourceFindingID == nil || *evs[0].SourceFindingID != source[fpr] || evs[0].SignoffID != nil {
				t.Errorf("%s: history = %+v, want the inheritance named", fpr, evs)
			}
		} else if len(evs) != 0 {
			t.Errorf("%s: nothing should be inherited, got %+v", fpr, evs)
		}
		if want == findings.AcceptedRisk && !strings.Contains(f.AcceptedRiskRationale, "compensating WAF rule") {
			t.Errorf("the accepted risk's reason must carry over: %q", f.AcceptedRiskRationale)
		}
	}
}

func TestDiffsIgnoreDismissedFindings(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	engs, a, b, target := twoEngagements(t)
	gone := record(t, engs, a, target, "fp-gone")
	set := record(t, engs, a, target, "fp-set-aside")
	if _, err := engs.Triage(ctx, set, TriageInput{To: findings.FalsePositive, ActorKind: findings.ActorOperator, Actor: "alice"}); err != nil {
		t.Fatal(err)
	}
	record(t, engs, b, target, "fp-new")

	diff, err := engs.DiffEngagements(ctx, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if len(diff.NotReobserved) != 1 || diff.NotReobserved[0].ID != gone {
		t.Errorf("not re-observed = %+v, want only the finding that went away (a dismissed one takes no part)", diff.NotReobserved)
	}
	retest, err := engs.RetestDiff(ctx, a, b)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range retest {
		if r.ID == set {
			t.Errorf("a dismissed baseline finding took part in the retest: %+v", r)
		}
	}
}
