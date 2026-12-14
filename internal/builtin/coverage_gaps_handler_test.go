package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"tester-harness/internal/mcp"

	"go.uber.org/zap"
)

// TestCoverageGapsHandler exercises the registered coverage_gaps tool end to end
// through the MCP server (no database): default scope, explicit techniques, and a
// well-formed trailing JSON block. The pure helpers (gapInputs/coverageStrings/
// renderGapReport) are covered separately in coverage_gaps_test.go.
func TestCoverageGapsHandler(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerCoverageGapsTool(srv, nil, zap.NewNop())

	res, _, err := srv.CallTool(context.Background(), "coverage_gaps", nil)
	if err != nil {
		t.Fatalf("CallTool coverage_gaps: %v", err)
	}
	if res.IsError {
		t.Fatalf("coverage_gaps returned IsError: %s", res.Content[0].Text)
	}
	text := res.Content[0].Text
	for _, want := range []string{"Purple-team ATT&CK coverage gap report", "techniques exercised", "blind spots"} {
		if !strings.Contains(text, want) {
			t.Errorf("coverage_gaps output missing %q", want)
		}
	}
	assertHasJSONBlock(t, text)

	// Scoped to explicit technique IDs.
	res2, _, err := srv.CallTool(context.Background(), "coverage_gaps",
		map[string]interface{}{"techniques": []interface{}{"T1190", "T1059.001"}})
	if err != nil {
		t.Fatalf("coverage_gaps with techniques: %v", err)
	}
	if res2.IsError {
		t.Fatalf("coverage_gaps with techniques IsError: %s", res2.Content[0].Text)
	}
}

// assertHasJSONBlock checks that text ends with a ```json fenced block whose body
// parses as JSON. Shared by the coverage_gaps and opsec_profile handler tests.
func assertHasJSONBlock(t *testing.T, text string) {
	t.Helper()
	start := strings.Index(text, "```json\n")
	if start < 0 {
		t.Fatalf("output has no ```json block:\n%s", text)
	}
	rest := text[start+len("```json\n"):]
	end := strings.Index(rest, "\n```")
	if end < 0 {
		t.Fatalf("output has an unterminated ```json block")
	}
	var v interface{}
	if err := json.Unmarshal([]byte(rest[:end]), &v); err != nil {
		t.Fatalf("fenced json block is not valid JSON: %v", err)
	}
}
