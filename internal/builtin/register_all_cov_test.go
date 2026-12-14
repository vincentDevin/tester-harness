package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/knowledge"
	"tester-harness/internal/mcp"
	"tester-harness/internal/skills"
)

func TestRegisterAllOptionalFamilies(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	registered := func(srv *mcp.Server, tool string) bool {
		_, _, err := srv.CallTool(ctx, tool, map[string]any{})
		return err == nil || !strings.Contains(err.Error(), "not found")
	}

	bare := mcp.NewServer(zap.NewNop())
	RegisterAll(RegisterDeps{Server: bare, Logger: zap.NewNop(), KnowledgeEnabled: true})
	for _, tool := range []string{mcp.ToolListKnowledgeRiskTypes, mcp.ToolSearchKnowledgeBase, mcp.ToolListSkills, mcp.ToolReadSkill} {
		if registered(bare, tool) {
			t.Errorf("%s registered without its dependencies", tool)
		}
	}
	if !registered(bare, mcp.ToolStartEngagement) {
		t.Error("core tools must register without optional dependencies")
	}

	full := mcp.NewServer(zap.NewNop())
	RegisterAll(RegisterDeps{
		Server:             full,
		Logger:             zap.NewNop(),
		KnowledgeEnabled:   true,
		KnowledgeRetriever: knowledge.NewRetriever(nil, nil, &knowledge.RetrievalConfig{}, zap.NewNop()),
		KnowledgeManager:   knowledge.NewManager(nil, t.TempDir(), zap.NewNop()),
		SkillsManager:      skills.NewManager(t.TempDir(), zap.NewNop()),
	})
	for _, tool := range []string{mcp.ToolListKnowledgeRiskTypes, mcp.ToolSearchKnowledgeBase, mcp.ToolListSkills, mcp.ToolReadSkill} {
		if !registered(full, tool) {
			t.Errorf("%s not registered", tool)
		}
	}
	if text, isErr := covACall(t, full, ctx, mcp.ToolListSkills, nil); isErr || !strings.Contains(text, "No skills are currently available") {
		t.Errorf("list_skills through RegisterAll = %v %q", isErr, text)
	}

	disabled := mcp.NewServer(zap.NewNop())
	RegisterAll(RegisterDeps{
		Server:             disabled,
		Logger:             zap.NewNop(),
		KnowledgeRetriever: knowledge.NewRetriever(nil, nil, &knowledge.RetrievalConfig{}, zap.NewNop()),
		KnowledgeManager:   knowledge.NewManager(nil, t.TempDir(), zap.NewNop()),
	})
	if registered(disabled, mcp.ToolSearchKnowledgeBase) {
		t.Error("knowledge tools registered while disabled")
	}
}
