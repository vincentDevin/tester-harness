package postgres

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
)

func TestGeneratedRulesLifecycle(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	p := newTestPool(t)
	engs := NewEngagements(p)
	engs.SetTargets(NewTargets(p))
	eng, err := engs.Start(ctx, Engagement{Name: "gen", Target: "app.example.com", Status: EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	store := NewGeneratedRules(p)

	cand, err := store.Record(ctx, RecordGeneratedInput{
		EngagementID: eng.ID,
		SourceKind:   GeneratedSourceObservation,
		SourceID:     7,
		Format:       "sigma",
		Title:        "generated: T1190",
		Techniques:   []string{"T1190"},
		Body:         "title: x\ndetection:\n    sel:\n        user_agent|contains: 'sqlmap'\n    condition: sel\n",
		BodySHA256:   "deadbeef",
		Provenance:   json.RawMessage(`{"generator":"detgen/1","exchanges":[1,2]}`),
		Validation:   json.RawMessage(`{"positive":2,"matched_positive":2,"matched_negative":0}`),
		Status:       GeneratedStatusCandidate,
	})
	if err != nil {
		t.Fatalf("record candidate: %v", err)
	}
	rej, err := store.Record(ctx, RecordGeneratedInput{
		EngagementID: eng.ID, SourceKind: GeneratedSourceFinding, Format: "sigma",
		Title: "rejected", Body: "title: y\ndetection:\n    sel:\n        uri|contains: 'and'\n    condition: sel\n",
		BodySHA256: "feed", Status: GeneratedStatusRejected,
	})
	if err != nil {
		t.Fatalf("record rejected: %v", err)
	}

	all, err := store.List(ctx, GeneratedRuleFilter{EngagementID: eng.ID})
	if err != nil || len(all) != 2 {
		t.Fatalf("list all: %v (n=%d)", err, len(all))
	}
	// Newest first; provenance round-trips.
	if all[0].ID != rej || all[1].ID != cand {
		t.Errorf("unexpected order: %d then %d", all[0].ID, all[1].ID)
	}
	var prov struct {
		Generator string  `json:"generator"`
		Exchanges []int64 `json:"exchanges"`
	}
	if err := json.Unmarshal(all[1].Provenance, &prov); err != nil || prov.Generator != "detgen/1" || len(prov.Exchanges) != 2 {
		t.Errorf("provenance round-trip: %v %+v", err, prov)
	}

	only, err := store.List(ctx, GeneratedRuleFilter{EngagementID: eng.ID, Status: GeneratedStatusCandidate})
	if err != nil || len(only) != 1 || only[0].ID != cand {
		t.Fatalf("filter candidate: %v (n=%d)", err, len(only))
	}

	// An operator approves the candidate.
	sign := int64(42)
	got, err := store.Review(ctx, ReviewInput{ID: cand, Approve: true, ReviewedBy: "op", SignoffID: &sign})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if got.Status != GeneratedStatusApproved || got.ReviewedBy != "op" || got.ReviewedAt == nil || got.SignoffID == nil || *got.SignoffID != 42 {
		t.Errorf("approve did not set review fields: %+v", got)
	}
	// A second review is refused.
	if _, err := store.Review(ctx, ReviewInput{ID: cand, Approve: false, ReviewedBy: "op2"}); !errors.Is(err, ErrNotCandidate) {
		t.Errorf("want ErrNotCandidate on re-review, got %v", err)
	}
}

func TestGeneratedRulesNilStore(t *testing.T) {
	t.Parallel()
	var s *GeneratedRules
	if _, err := s.Record(context.Background(), RecordGeneratedInput{}); err == nil {
		t.Error("nil store Record should error")
	}
	if _, err := s.List(context.Background(), GeneratedRuleFilter{}); err == nil {
		t.Error("nil store List should error")
	}
	if _, err := s.Review(context.Background(), ReviewInput{}); err == nil {
		t.Error("nil store Review should error")
	}
	if NewGeneratedRules(nil) != nil {
		t.Error("NewGeneratedRules(nil) should be nil")
	}
}
