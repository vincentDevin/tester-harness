package postgres

import (
	"context"
	"testing"
)

func seedPack(t *testing.T) (*DetectionPacks, DetectionPack) {
	t.Helper()
	pool := newTestPool(t)
	s := NewDetectionPacks(pool)
	pack, err := s.Import(context.Background(), ImportPackInput{
		Name: "agentic", Version: "1.2", License: "DRL", Source: "example-corp", ArchiveSHA256: "abc",
		ATTCKVersion: "ATT&CK Enterprise 19.2", SkippedCount: 1, ImportedBy: "operator",
		Rules: []ImportRuleInput{
			{
				RuleUID: "uid-1", Format: "sigma", Title: "Suspicious cmd", Level: "high", Status: "stable",
				LogSource:  map[string]string{"category": "process_creation", "product": "windows"},
				Techniques: []string{"T1059.001"}, UnknownTechniques: []string{"T9999"},
				Body: "title: x", BodySHA256: "s1", Path: "a/x.yml", Evaluable: true,
			},
			{
				RuleUID: "2001", Format: "suricata", Title: "ET brute",
				Techniques: []string{"T1110"}, Body: "alert ...", BodySHA256: "s2", Path: "b/y.rules",
			},
		},
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	return s, pack
}

func TestDetectionPacksImportAndList(t *testing.T) {
	t.Parallel()
	s, pack := seedPack(t)
	ctx := context.Background()

	if pack.RuleCount != 2 || pack.SkippedCount != 1 || pack.Name != "agentic" || pack.ImportedAt.IsZero() {
		t.Fatalf("pack = %+v", pack)
	}

	packs, err := s.ListPacks(ctx, 0)
	if err != nil || len(packs) != 1 || packs[0].ID != pack.ID {
		t.Fatalf("ListPacks = %+v (%v)", packs, err)
	}

	// Round-trip: logsource (JSONB) and techniques (TEXT[]).
	all, err := s.ListRules(ctx, RuleFilter{})
	if err != nil || len(all) != 2 {
		t.Fatalf("ListRules all = %d (%v)", len(all), err)
	}
	var sigma DetectionRule
	for _, r := range all {
		if r.Format == "sigma" {
			sigma = r
		}
	}
	if sigma.LogSource["category"] != "process_creation" || sigma.LogSource["product"] != "windows" {
		t.Errorf("logsource round-trip = %v", sigma.LogSource)
	}
	if len(sigma.Techniques) != 1 || sigma.Techniques[0] != "T1059.001" || len(sigma.UnknownTechniques) != 1 || !sigma.Evaluable {
		t.Errorf("sigma rule = %+v", sigma)
	}

	// Filters.
	if byTech, _ := s.ListRules(ctx, RuleFilter{Technique: "t1059.001"}); len(byTech) != 1 || byTech[0].RuleUID != "uid-1" {
		t.Errorf("by technique = %+v", byTech)
	}
	if byTech, _ := s.ListRules(ctx, RuleFilter{Technique: "T9999"}); len(byTech) != 0 {
		t.Errorf("unknown techniques are not the technique index: %+v", byTech)
	}
	if bySur, _ := s.ListRules(ctx, RuleFilter{Format: "SURICATA"}); len(bySur) != 1 || bySur[0].RuleUID != "2001" {
		t.Errorf("by format = %+v", bySur)
	}
	if byPack, _ := s.ListRules(ctx, RuleFilter{PackID: pack.ID}); len(byPack) != 2 {
		t.Errorf("by pack = %d", len(byPack))
	}
	if byPack, _ := s.ListRules(ctx, RuleFilter{PackID: 424242}); len(byPack) != 0 {
		t.Errorf("other pack = %d", len(byPack))
	}
	if byQ, _ := s.ListRules(ctx, RuleFilter{Query: "brute"}); len(byQ) != 1 || byQ[0].RuleUID != "2001" {
		t.Errorf("by query = %+v", byQ)
	}
	if lim, _ := s.ListRules(ctx, RuleFilter{Limit: 1}); len(lim) != 1 {
		t.Errorf("limit = %d", len(lim))
	}
}

func TestDetectionPacksDuplicateRuleIgnored(t *testing.T) {
	t.Parallel()
	pool := newTestPool(t)
	s := NewDetectionPacks(pool)
	pack, err := s.Import(context.Background(), ImportPackInput{
		Name: "dup",
		Rules: []ImportRuleInput{
			{RuleUID: "same", Format: "sigma", Title: "first"},
			{RuleUID: "same", Format: "sigma", Title: "second"}, // same (pack, format, uid)
		},
	})
	if err != nil {
		t.Fatalf("Import: %v", err)
	}
	rules, _ := s.ListRules(context.Background(), RuleFilter{PackID: pack.ID})
	if len(rules) != 1 {
		t.Errorf("duplicate rule_uid should be ignored, got %d rows", len(rules))
	}
}

func TestDetectionPacksNilAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	if NewDetectionPacks(nil) != nil {
		t.Error("NewDetectionPacks(nil) should be nil")
	}
	var s *DetectionPacks
	if _, err := s.Import(ctx, ImportPackInput{Name: "x"}); err == nil {
		t.Error("nil Import should error")
	}
	if _, err := s.ListPacks(ctx, 0); err == nil {
		t.Error("nil ListPacks should error")
	}
	if _, err := s.ListRules(ctx, RuleFilter{}); err == nil {
		t.Error("nil ListRules should error")
	}
	live := NewDetectionPacks(newTestPool(t))
	if _, err := live.Import(ctx, ImportPackInput{Name: "  "}); err == nil {
		t.Error("a blank pack name should be refused")
	}
}
