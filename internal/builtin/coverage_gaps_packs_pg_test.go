package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/attck/detgaps"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

// TestCoverageGapsPrefersImportedPacks: with a pack imported, the coverage gap
// report is built from its rules (and says so); with none, it falls back to the
// embedded summary.
func TestCoverageGapsPrefersImportedPacks(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	packs := pgdb.NewDetectionPacks(pool)

	srv := mcp.NewServer(zap.NewNop())
	registerCoverageGapsTool(srv, packs, zap.NewNop())
	run := func() detgaps.GapReport {
		res, _, err := srv.CallTool(ctx, "coverage_gaps",
			map[string]interface{}{"techniques": []interface{}{"T1059", "T1110"}})
		if err != nil {
			t.Fatal(err)
		}
		block := res.Content[0].Text
		start := strings.Index(block, "```json\n") + len("```json\n")
		end := strings.Index(block[start:], "\n```")
		var rep detgaps.GapReport
		if err := json.Unmarshal([]byte(block[start:start+end]), &rep); err != nil {
			t.Fatalf("report json: %v", err)
		}
		return rep
	}

	// No pack imported yet: the embedded summary is used.
	if rep := run(); strings.Contains(rep.DetectionSource, "imported detection packs") {
		t.Errorf("with no pack, source should be the embedded summary, got %q", rep.DetectionSource)
	}

	// Import a pack that covers T1059 but not T1110.
	if _, err := packs.Import(ctx, pgdb.ImportPackInput{Name: "p", Rules: []pgdb.ImportRuleInput{
		{RuleUID: "a", Format: "sigma", Techniques: []string{"T1059"}},
		{RuleUID: "b", Format: "suricata", Techniques: []string{"T1059"}},
	}}); err != nil {
		t.Fatalf("import: %v", err)
	}

	rep := run()
	if !strings.Contains(rep.DetectionSource, "imported detection packs") {
		t.Fatalf("with a pack, source should name imported packs, got %q", rep.DetectionSource)
	}
	byTech := map[string]detgaps.TechniqueGap{}
	for _, r := range rep.Techniques {
		byTech[r.Technique] = r
	}
	if g := byTech["T1059"]; !g.DetectionAvailable || g.DetectionScore != 2 || len(g.RuleTypes) != 2 {
		t.Errorf("T1059 should be covered by 2 rules in 2 formats, got %+v", g)
	}
	if g := byTech["T1110"]; g.DetectionAvailable {
		t.Errorf("T1110 should be a blind spot, got %+v", g)
	}
}
