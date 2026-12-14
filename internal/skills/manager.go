// Package skills loads filesystem-backed skill definitions from a directory.
// A Manager reads each skill's SKILL.md (falling back to skill.md/README.md),
// parses optional YAML front matter for name and description, caches the
// result, and can concatenate several skills' content into a single prompt
// block for injection.
package skills

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"go.uber.org/zap"
)

// Manager loads skill documents from a directory and overlays runtime revisions.
type Manager struct {
	skillsDir string
	logger    *zap.Logger
	skills    map[string]*Skill
	overlays  map[string]string
	mu        sync.RWMutex
}

// Skill is one parsed skill document.
type Skill struct {
	Name        string
	Description string
	Content     string
	Path        string
}

// NewManager returns a manager rooted at skillsDir.
func NewManager(skillsDir string, logger *zap.Logger) *Manager {
	return &Manager{
		skillsDir: skillsDir,
		logger:    logger,
		skills:    make(map[string]*Skill),
		overlays:  make(map[string]string),
	}
}

// LoadSkill returns the named skill from the overlay or the skills directory.
func (m *Manager) LoadSkill(skillName string) (*Skill, error) {

	m.mu.RLock()
	if content, ok := m.overlays[skillName]; ok {
		m.mu.RUnlock()
		return &Skill{
			Name: skillName, Description: "reloaded from the capability layer",
			Content: content, Path: "capability://skill/" + skillName,
		}, nil
	}
	if skill, exists := m.skills[skillName]; exists {
		m.mu.RUnlock()
		return skill, nil
	}
	m.mu.RUnlock()

	skillPath := filepath.Join(m.skillsDir, skillName)

	if _, err := os.Stat(skillPath); os.IsNotExist(err) {
		return nil, fmt.Errorf("skill %s not found", skillName)
	}

	skillFile := filepath.Join(skillPath, "SKILL.md")
	if _, err := os.Stat(skillFile); os.IsNotExist(err) {

		alternatives := []string{
			filepath.Join(skillPath, "skill.md"),
			filepath.Join(skillPath, "README.md"),
			filepath.Join(skillPath, "readme.md"),
		}
		found := false
		for _, alt := range alternatives {
			if _, err := os.Stat(alt); err == nil {
				skillFile = alt
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("skill file not found for %s", skillName)
		}
	}

	content, err := os.ReadFile(skillFile)
	if err != nil {
		return nil, fmt.Errorf("failed to read skill file: %w", err)
	}

	skill := m.parseSkillContent(string(content), skillName, skillPath)

	m.mu.Lock()

	if existing, exists := m.skills[skillName]; exists {
		m.mu.Unlock()
		return existing, nil
	}
	m.skills[skillName] = skill
	m.mu.Unlock()

	return skill, nil
}

// ListSkills lists the available skill names, including active overlays.
func (m *Manager) ListSkills() ([]string, error) {
	if _, err := os.Stat(m.skillsDir); os.IsNotExist(err) {
		return []string{}, nil
	}

	entries, err := os.ReadDir(m.skillsDir)
	if err != nil {
		return nil, fmt.Errorf("failed to read skills directory: %w", err)
	}

	var skills []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}

		skillName := entry.Name()

		skillFile := filepath.Join(m.skillsDir, skillName, "SKILL.md")
		if _, err := os.Stat(skillFile); err == nil {
			skills = append(skills, skillName)
			continue
		}

		alternatives := []string{
			filepath.Join(m.skillsDir, skillName, "skill.md"),
			filepath.Join(m.skillsDir, skillName, "README.md"),
			filepath.Join(m.skillsDir, skillName, "readme.md"),
		}
		for _, alt := range alternatives {
			if _, err := os.Stat(alt); err == nil {
				skills = append(skills, skillName)
				break
			}
		}
	}

	m.mu.RLock()
	for name := range m.overlays {
		found := false
		for _, existing := range skills {
			if existing == name {
				found = true
				break
			}
		}
		if !found {
			skills = append(skills, name)
		}
	}
	m.mu.RUnlock()
	sort.Strings(skills)
	return skills, nil
}

// SetOverlay installs or replaces a skill document at runtime. The overlay
// takes precedence over the filesystem copy until cleared.
func (m *Manager) SetOverlay(name, content string) {
	m.mu.Lock()
	m.overlays[name] = content
	m.mu.Unlock()
}

// ClearOverlay removes a reloaded skill document, falling back to the
// filesystem copy.
func (m *Manager) ClearOverlay(name string) {
	m.mu.Lock()
	delete(m.overlays, name)
	m.mu.Unlock()
}

func (m *Manager) parseSkillContent(content, skillName, skillPath string) *Skill {
	skill := &Skill{
		Name: skillName,
		Path: skillPath,
	}

	if strings.HasPrefix(content, "---") {
		parts := strings.SplitN(content, "---", 3)
		if len(parts) >= 3 {

			frontMatter := parts[1]
			lines := strings.Split(frontMatter, "\n")
			for _, line := range lines {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "name:") {
					name := strings.TrimSpace(strings.TrimPrefix(line, "name:"))
					name = strings.Trim(name, `"'`)
					if name != "" {
						skill.Name = name
					}
				} else if strings.HasPrefix(line, "description:") {
					desc := strings.TrimSpace(strings.TrimPrefix(line, "description:"))
					desc = strings.Trim(desc, `"'`)
					skill.Description = desc
				}
			}

			if len(parts) == 3 {
				skill.Content = strings.TrimSpace(parts[2])
			}
		} else {

			skill.Content = content
		}
	} else {

		skill.Content = content
	}

	if skill.Content == "" {
		skill.Content = skill.Description
	}

	return skill
}
