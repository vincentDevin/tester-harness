package builtin

import (
	"path/filepath"
	"slices"
	"testing"

	"tester-harness/internal/config"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
)

// The shipped Detection Validation role grants the beacon tests and the
// detection tools, passive discovery only, and nothing that exploits: every
// external tool it lists is marked passive, and the only high-risk tool is the
// operator-approved beacon deploy.
func TestDetectionValidationRoleCannotExploit(t *testing.T) {
	t.Parallel()
	root := filepath.Join("..", "..")
	role, err := config.LoadRoleFromFile(filepath.Join(root, "roles", "Detection Validation.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if role.Name != "Detection Validation" || !role.Enabled {
		t.Fatalf("role = %q enabled=%v", role.Name, role.Enabled)
	}

	gated := []string{"beacon_test_techniques", "beacon_test_deploy", "beacon_test_status", "beacon_test_teardown", "generate_detection"}
	required := append([]string{mcp.ToolRecordVulnerability, mcp.ToolListKnowledgeRiskTypes, mcp.ToolSearchKnowledgeBase,
		mcp.ToolListSkills, mcp.ToolReadSkill, mcp.ToolAdjudicate, mcp.ToolCoverageGrid}, gated...)
	for _, name := range required {
		if !slices.Contains(role.Tools, name) {
			t.Errorf("role is missing %s", name)
		}
	}

	builtins := mcp.BuiltinToolNames()
	for _, name := range role.Tools {
		if sandbox.IsHighRiskTool(name) && name != "beacon_test_deploy" {
			t.Errorf("role grants high-risk tool %s", name)
		}
		if slices.Contains(builtins, name) || slices.Contains(gated, name) {
			continue
		}
		tool, err := config.LoadToolFromFile(filepath.Join(root, "tools", name+".yaml"))
		if err != nil {
			t.Errorf("role lists %s, which is neither a builtin nor a shipped tool: %v", name, err)
			continue
		}
		if !tool.Passive {
			t.Errorf("role grants %s, which is not a passive tool", name)
		}
	}
}
