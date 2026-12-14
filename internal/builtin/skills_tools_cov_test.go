package builtin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/mcp"
	"tester-harness/internal/skills"
)

// skillsToolsStats records skill statistics writes.
type skillsToolsStats struct {
	err   error
	calls []string
}

func (s *skillsToolsStats) UpdateSkillStats(name string, total, ok, failed int, _ *time.Time) error {
	if s.err != nil {
		return s.err
	}
	s.calls = append(s.calls, fmt.Sprintf("%s:%d%d%d", name, total, ok, failed))
	return nil
}

func (s *skillsToolsStats) LoadSkillStats() (map[string]*SkillStats, error) { return nil, nil }

func writeSkill(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, name, "SKILL.md"), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSkillsToolsListAndRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	stats := &skillsToolsStats{}
	srv := mcp.NewServer(zap.NewNop())
	RegisterSkillsToolWithStorage(srv, skills.NewManager(filepath.Join(dir, "missing"), zap.NewNop()), stats, zap.NewNop())

	text, isErr := covACall(t, srv, ctx, mcp.ToolListSkills, nil)
	if isErr || !strings.Contains(text, "No skills are currently available") {
		t.Errorf("empty list = %v %q", isErr, text)
	}

	srv = mcp.NewServer(zap.NewNop())
	RegisterSkillsToolWithStorage(srv, skills.NewManager(dir, zap.NewNop()), stats, zap.NewNop())
	writeSkill(t, dir, "sql-injection-testing", "---\nname: SQL Injection\ndescription: \"Find injectable parameters\"\n---\n\nStart with a single quote.")
	writeSkill(t, dir, "recon", "plain body")
	if err := os.MkdirAll(filepath.Join(dir, "no-file"), 0o755); err != nil {
		t.Fatal(err)
	}

	text, isErr = covACall(t, srv, ctx, mcp.ToolListSkills, nil)
	if isErr || !strings.Contains(text, "There are 2 available skills") || !strings.Contains(text, "1. recon") || !strings.Contains(text, "2. sql-injection-testing") {
		t.Errorf("list = %v %q", isErr, text)
	}

	text, isErr = covACall(t, srv, ctx, mcp.ToolReadSkill, map[string]any{"skill_name": "sql-injection-testing"})
	for _, want := range []string{"## Skill: SQL Injection", "**Description**: Find injectable parameters", "Start with a single quote.", "*Skill path: "} {
		if isErr || !strings.Contains(text, want) {
			t.Errorf("read missing %q in %q", want, text)
		}
	}
	text, isErr = covACall(t, srv, ctx, mcp.ToolReadSkill, map[string]any{"skill_name": "recon"})
	if isErr || strings.Contains(text, "**Description**") || !strings.Contains(text, "plain body") {
		t.Errorf("read without description = %v %q", isErr, text)
	}

	for _, args := range []map[string]any{{}, {"skill_name": ""}, {"skill_name": 3}} {
		if text, isErr := covACall(t, srv, ctx, mcp.ToolReadSkill, args); !isErr || !strings.Contains(text, "skill_name parameter is required") {
			t.Errorf("read %v = %v %q", args, isErr, text)
		}
	}
	text, isErr = covACall(t, srv, ctx, mcp.ToolReadSkill, map[string]any{"skill_name": "absent"})
	if !isErr || !strings.Contains(text, "Failed to read skill") || !strings.Contains(text, "list_skills") {
		t.Errorf("read absent = %v %q", isErr, text)
	}
	if want := []string{"sql-injection-testing:110", "recon:110", "absent:101"}; strings.Join(stats.calls, ",") != strings.Join(want, ",") {
		t.Errorf("stats writes = %v, want %v", stats.calls, want)
	}

	// A failing stats store never blocks the read; neither does having none.
	stats.err = errors.New("stats store down")
	if text, isErr := covACall(t, srv, ctx, mcp.ToolReadSkill, map[string]any{"skill_name": "recon"}); isErr || !strings.Contains(text, "plain body") {
		t.Errorf("read with failing stats = %v %q", isErr, text)
	}
	bare := mcp.NewServer(zap.NewNop())
	RegisterSkillsToolWithStorage(bare, skills.NewManager(dir, zap.NewNop()), nil, zap.NewNop())
	if text, isErr := covACall(t, bare, ctx, mcp.ToolReadSkill, map[string]any{"skill_name": "recon"}); isErr || !strings.Contains(text, "plain body") {
		t.Errorf("read without stats = %v %q", isErr, text)
	}
}

func TestSkillsToolsListFailure(t *testing.T) {
	t.Parallel()
	file := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := mcp.NewServer(zap.NewNop())
	RegisterSkillsToolWithStorage(srv, skills.NewManager(file, zap.NewNop()), nil, zap.NewNop())
	text, isErr := covACall(t, srv, context.Background(), mcp.ToolListSkills, nil)
	if !isErr || !strings.Contains(text, "Failed to get skills list") {
		t.Errorf("unreadable skills dir = %v %q", isErr, text)
	}
}
