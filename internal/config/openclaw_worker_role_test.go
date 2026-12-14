package config

import (
	"path/filepath"
	"slices"
	"testing"
)

// The slim OpenClaw worker role shipped in roles/ must stay read-only:
// knowledge/CVE research, lesson/capability proposals and PoC drafting only.
// Any target-execution or approval tool in it would defeat the worker's
// containment boundary.
func TestOpenClawResearchWorkerRoleIsReadOnly(t *testing.T) {
	t.Parallel()
	roles, warnings, err := LoadRolesFromDir(filepath.Join("..", "..", "roles"))
	if err != nil {
		t.Fatalf("LoadRolesFromDir: %v", err)
	}
	if len(warnings) > 0 {
		t.Logf("role load warnings (other roles): %v", warnings)
	}
	role, ok := roles["OpenClaw Research Worker"]
	if !ok {
		t.Fatal("OpenClaw Research Worker role is missing")
	}
	if !role.Enabled {
		t.Error("OpenClaw Research Worker role is disabled")
	}
	allowed := []string{
		"search_knowledge_base", "list_knowledge_risk_types", "list_skills", "read_skill",
		"cve_matches", "cve_lookup", "draft_poc", "submit_poc", "list_pocs",
		"list_lesson_candidates", "list_authorizations", "start_engagement",
		"stage_capability_revision", "list_capability_revisions", "get_capability_revision",
	}
	for _, tool := range role.Tools {
		if !slices.Contains(allowed, tool) {
			t.Errorf("worker role grants non-research tool %q", tool)
		}
	}
	for _, want := range []string{
		"search_knowledge_base", "list_lesson_candidates", "list_authorizations", "start_engagement", "draft_poc", "submit_poc",
		"stage_capability_revision", "get_capability_revision",
	} {
		if !slices.Contains(role.Tools, want) {
			t.Errorf("worker role is missing %q", want)
		}
	}
}
