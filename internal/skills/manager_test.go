package skills

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"

	"go.uber.org/zap"
)

func writeSkill(t *testing.T, dir, name, file, body string) {
	t.Helper()
	d := filepath.Join(dir, name)
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, file), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLoadSkillFrontMatter(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSkill(t, dir, "recon", "SKILL.md", "---\nname: \"Recon Basics\"\ndescription: 'Map the surface'\n---\n\n# Body\nstep 1\n")
	m := NewManager(dir, zap.NewNop())

	s, err := m.LoadSkill("recon")
	if err != nil {
		t.Fatal(err)
	}
	if s.Name != "Recon Basics" || s.Description != "Map the surface" {
		t.Errorf("name/desc = %q/%q", s.Name, s.Description)
	}
	if s.Content != "# Body\nstep 1" {
		t.Errorf("content = %q", s.Content)
	}
	if s.Path != filepath.Join(dir, "recon") {
		t.Errorf("path = %q", s.Path)
	}

	again, err := m.LoadSkill("recon")
	if err != nil || again != s {
		t.Errorf("second load should return the cached skill: %v", err)
	}
}

func TestParseSkillContent(t *testing.T) {
	t.Parallel()
	m := NewManager(t.TempDir(), zap.NewNop())
	tests := []struct {
		name, in         string
		wantName, wantDe string
		wantContent      string
	}{
		{"no front matter", "just text", "dir", "", "just text"},
		{"unterminated front matter", "---\nname: x\nno end", "dir", "", "---\nname: x\nno end"},
		{"empty name keeps dir name", "---\nname:\ndescription: d\n---\nbody", "dir", "d", "body"},
		{"empty body falls back to description", "---\nname: n\ndescription: only desc\n---\n", "n", "only desc", "only desc"},
		{"unknown keys ignored", "---\nfoo: bar\n---\nbody", "dir", "", "body"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := m.parseSkillContent(tt.in, "dir", "/p")
			if s.Name != tt.wantName || s.Description != tt.wantDe || s.Content != tt.wantContent {
				t.Errorf("got %+v", s)
			}
		})
	}
}

func TestLoadSkillErrors(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	m := NewManager(dir, zap.NewNop())

	if _, err := m.LoadSkill("missing"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Errorf("missing skill err = %v", err)
	}
	if _, err := m.LoadSkill("empty"); err == nil || !strings.Contains(err.Error(), "skill file not found") {
		t.Errorf("empty dir err = %v", err)
	}

	// SKILL.md as a directory is stat-able but unreadable as a file.
	if err := os.MkdirAll(filepath.Join(dir, "bad", "SKILL.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := m.LoadSkill("bad"); err == nil || !strings.Contains(err.Error(), "failed to read") {
		t.Errorf("unreadable err = %v", err)
	}
}

func TestLoadSkillFallbackFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	// Distinct names so the lookup is exact on case-insensitive filesystems.
	writeSkill(t, dir, "alt", "README.md", "readme body")
	m := NewManager(dir, zap.NewNop())
	s, err := m.LoadSkill("alt")
	if err != nil {
		t.Fatal(err)
	}
	if s.Content != "readme body" || s.Name != "alt" {
		t.Errorf("got %+v", s)
	}
}

func TestListSkills(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSkill(t, dir, "a", "SKILL.md", "x")
	writeSkill(t, dir, "b", "README.md", "x")
	writeSkill(t, dir, "none", "notes.txt", "x")
	if err := os.WriteFile(filepath.Join(dir, "stray.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := NewManager(dir, zap.NewNop()).ListSkills()
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, []string{"a", "b"}) {
		t.Errorf("got %v", got)
	}

	got, err = NewManager(filepath.Join(dir, "absent"), zap.NewNop()).ListSkills()
	if err != nil || len(got) != 0 {
		t.Errorf("missing dir = %v, %v", got, err)
	}

	// A regular file as the skills dir cannot be listed.
	if _, err := NewManager(filepath.Join(dir, "stray.md"), zap.NewNop()).ListSkills(); err == nil {
		t.Error("expected error listing a file")
	}
}

func TestLoadSkillConcurrent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSkill(t, dir, "s", "SKILL.md", "body")
	m := NewManager(dir, zap.NewNop())
	var wg sync.WaitGroup
	res := make([]*Skill, 8)
	for i := range res {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i], _ = m.LoadSkill("s")
		}()
	}
	wg.Wait()
	for _, s := range res {
		if s == nil || s != res[0] {
			t.Fatal("concurrent loads must converge on one cached skill")
		}
	}
}

func TestSkillOverlaysTakePrecedenceAndClear(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeSkill(t, dir, "recon", "SKILL.md", "---\nname: Recon\ndescription: disk\n---\n\n# Disk body")
	m := NewManager(dir, zap.NewNop())

	// An overlay with a new name appears in both reads and the listing.
	m.SetOverlay("reloaded", "# Overlaid")
	names, err := m.ListSkills()
	if err != nil {
		t.Fatal(err)
	}
	if !sort.StringsAreSorted(names) || !reflect.DeepEqual(names, []string{"recon", "reloaded"}) {
		t.Fatalf("ListSkills with overlay = %v", names)
	}
	s, err := m.LoadSkill("reloaded")
	if err != nil || s.Content != "# Overlaid" || s.Path != "capability://skill/reloaded" {
		t.Fatalf("LoadSkill(overlay) = %+v, %v", s, err)
	}
	// An overlay replaces a disk skill until cleared, then the disk copy returns.
	m.SetOverlay("recon", "# Reloaded body")
	s, err = m.LoadSkill("recon")
	if err != nil || s.Content != "# Reloaded body" {
		t.Fatalf("LoadSkill(overlaid disk skill) = %+v, %v", s, err)
	}
	m.ClearOverlay("recon")
	s, err = m.LoadSkill("recon")
	if err != nil || s.Content != "# Disk body" {
		t.Fatalf("LoadSkill after ClearOverlay = %+v, %v", s, err)
	}
	m.ClearOverlay("reloaded")
	if _, err := m.LoadSkill("reloaded"); err == nil {
		t.Error("cleared overlay still loads")
	}
}
