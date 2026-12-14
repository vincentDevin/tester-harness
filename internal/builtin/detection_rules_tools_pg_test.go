package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

func TestDetectionRulesTool(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	packs := pgdb.NewDetectionPacks(pool)
	if _, err := packs.Import(ctx, pgdb.ImportPackInput{Name: "p", Rules: []pgdb.ImportRuleInput{
		{RuleUID: "u1", Format: "sigma", Title: "Command execution", Techniques: []string{"T1059"}},
		{RuleUID: "2001", Format: "suricata", Title: "Brute force", Techniques: []string{"T1110"}},
	}}); err != nil {
		t.Fatalf("seed pack: %v", err)
	}

	srv := mcp.NewServer(zap.NewNop())
	registerDetectionRulesTool(srv, packs, nil)
	call := func(args map[string]any) (map[string]any, bool) {
		res, _, err := srv.CallTool(ctx, "detection_rules", args)
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
			t.Fatalf("tool output not JSON: %v (%q)", err, res.Content[0].Text)
		}
		return out, res.IsError
	}

	all, isErr := call(map[string]any{})
	if isErr || all["count"].(float64) != 2 {
		t.Fatalf("all rules = %v (err=%v)", all["count"], isErr)
	}
	if note, _ := all["note"].(string); !strings.Contains(note, "third-party") {
		t.Errorf("output is not framed as untrusted: %q", note)
	}

	byTech, _ := call(map[string]any{"technique": "T1059"})
	if byTech["count"].(float64) != 1 {
		t.Errorf("by technique = %v, want 1", byTech["count"])
	}
	byFmt, _ := call(map[string]any{"format": "suricata"})
	if byFmt["count"].(float64) != 1 {
		t.Errorf("by format = %v, want 1", byFmt["count"])
	}
	byQuery, _ := call(map[string]any{"query": "brute"})
	if byQuery["count"].(float64) != 1 {
		t.Errorf("by query = %v, want 1", byQuery["count"])
	}

	// With no store, the tool refuses rather than panics.
	bare := mcp.NewServer(zap.NewNop())
	registerDetectionRulesTool(bare, nil, nil)
	res, _, err := bare.CallTool(ctx, "detection_rules", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].Text, "imported pack") {
		t.Errorf("no store = %q", res.Content[0].Text)
	}

	// A nil server registration is a no-op.
	registerDetectionRulesTool(nil, packs, nil)
}
