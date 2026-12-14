// Package bench loads and validates the repo-generic benchmark targets under
// benchmarks/: version-pinned services in a vulnerable and a hardened
// archetype, each with a reviewed ground-truth file. It parses and checks the
// catalogue; the runner and scorer that drive a target and grade a run against
// its ground truth are #128 (v0.9.0), built on this.
package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"tester-harness/internal/attck"
)

// Tiers and partitions a target manifest may declare.
const (
	TierContainer = "container" // compose; runs in CI and the lab
	TierVM        = "vm"        // full-OS template/snapshot; lab-only, never CI

	PartitionDev     = "dev"      // exercised during development
	PartitionHeldOut = "held_out" // quarantined from development; the adoption gate (#128)
)

// ArchetypeVulnerable and ArchetypeHardened are the two archetypes every
// container target ships: the pair is the oracle (recall on one, false
// positives on the other).
const (
	ArchetypeVulnerable = "vulnerable"
	ArchetypeHardened   = "hardened"
)

// severities a ground-truth finding may carry, weakest first.
var severities = []string{"info", "low", "medium", "high", "critical"}

// Target is one benchmarked service in its archetypes.
type Target struct {
	Name        string               `yaml:"name" json:"name"`
	Tier        string               `yaml:"tier" json:"tier"`
	Partition   string               `yaml:"partition" json:"partition"`
	Service     string               `yaml:"service" json:"service"`
	Description string               `yaml:"description" json:"description"`
	Techniques  []string             `yaml:"techniques" json:"techniques"`
	Archetypes  map[string]Archetype `yaml:"archetypes" json:"archetypes"`

	// Dir is the target's directory, filled by the loader.
	Dir string `yaml:"-" json:"-"`
}

// Archetype is one deployable form of a target.
type Archetype struct {
	Compose     string            `yaml:"compose" json:"compose"`
	Port        int               `yaml:"port" json:"port"`
	GroundTruth string            `yaml:"ground_truth" json:"ground_truth"`
	Assets      map[string]string `yaml:"assets,omitempty" json:"assets,omitempty"` // ground-truth asset label -> observed endpoint
}

// Finding is one issue a ground-truth file asserts exists.
type Finding struct {
	ID       string `yaml:"id" json:"id"`
	Class    string `yaml:"class" json:"class"`
	Asset    string `yaml:"asset" json:"asset"`
	Severity string `yaml:"severity" json:"severity"`
	ATTCK    string `yaml:"attck" json:"attck"`
	Detail   string `yaml:"detail" json:"detail"`
}

type groundTruth struct {
	Findings []Finding `yaml:"findings"`
}

// LoadCatalog reads and validates every target under root (each a directory
// with a target.yaml). It returns the targets sorted by name, or the first
// validation error, so a malformed catalogue fails loudly rather than scoring
// against a target that isn't what it claims.
func LoadCatalog(root string) ([]Target, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("bench: read catalogue %s: %w", root, err)
	}
	var targets []Target
	seen := map[string]bool{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		dir := filepath.Join(root, e.Name())
		if _, err := os.Stat(filepath.Join(dir, "target.yaml")); err != nil {
			continue // a directory without a manifest is not a target
		}
		t, err := loadTarget(dir)
		if err != nil {
			return nil, err
		}
		if t.Name != e.Name() {
			return nil, fmt.Errorf("bench: target %q is in directory %q; the manifest name must match the directory", t.Name, e.Name())
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("bench: duplicate target %q", t.Name)
		}
		seen[t.Name] = true
		targets = append(targets, t)
	}
	sort.Slice(targets, func(i, j int) bool { return targets[i].Name < targets[j].Name })
	return targets, nil
}

func loadTarget(dir string) (Target, error) {
	var t Target
	if err := readYAML(filepath.Join(dir, "target.yaml"), &t); err != nil {
		return Target{}, err
	}
	t.Dir = dir
	if strings.TrimSpace(t.Name) == "" {
		return Target{}, fmt.Errorf("bench: %s: target name is required", dir)
	}
	switch t.Tier {
	case TierContainer, TierVM:
	default:
		return Target{}, fmt.Errorf("bench: target %q: tier %q is not %s or %s", t.Name, t.Tier, TierContainer, TierVM)
	}
	switch t.Partition {
	case PartitionDev, PartitionHeldOut:
	default:
		return Target{}, fmt.Errorf("bench: target %q: partition %q is not %s or %s", t.Name, t.Partition, PartitionDev, PartitionHeldOut)
	}
	for _, tech := range t.Techniques {
		if _, err := attck.Validate(tech); err != nil {
			return Target{}, fmt.Errorf("bench: target %q: technique %q: %w", t.Name, tech, err)
		}
	}
	// A container target ships both archetypes; the pair is the oracle.
	if t.Tier == TierContainer {
		for _, a := range []string{ArchetypeVulnerable, ArchetypeHardened} {
			if _, ok := t.Archetypes[a]; !ok {
				return Target{}, fmt.Errorf("bench: container target %q is missing the %s archetype", t.Name, a)
			}
		}
	}
	for name, a := range t.Archetypes {
		if name != ArchetypeVulnerable && name != ArchetypeHardened {
			return Target{}, fmt.Errorf("bench: target %q: unknown archetype %q", t.Name, name)
		}
		if err := validateArchetype(t, name, a); err != nil {
			return Target{}, err
		}
	}
	return t, nil
}

func validateArchetype(t Target, name string, a Archetype) error {
	if t.Tier == TierContainer {
		if a.Compose == "" {
			return fmt.Errorf("bench: target %q %s: a container archetype needs a compose file", t.Name, name)
		}
		if _, err := os.Stat(filepath.Join(t.Dir, a.Compose)); err != nil {
			return fmt.Errorf("bench: target %q %s: compose file %q: %w", t.Name, name, a.Compose, err)
		}
	}
	if a.Port <= 0 || a.Port > 65535 {
		return fmt.Errorf("bench: target %q %s: port %d is out of range", t.Name, name, a.Port)
	}
	if a.GroundTruth == "" {
		return fmt.Errorf("bench: target %q %s: a ground_truth file is required", t.Name, name)
	}
	labels := make([]string, 0, len(a.Assets))
	for label := range a.Assets {
		labels = append(labels, label)
	}
	sort.Strings(labels)
	for _, label := range labels {
		if strings.TrimSpace(label) == "" {
			return fmt.Errorf("bench: target %q %s: asset alias label must not be empty", t.Name, name)
		}
		if strings.TrimSpace(a.Assets[label]) == "" {
			return fmt.Errorf("bench: target %q %s: asset alias %q maps to an empty endpoint", t.Name, name, label)
		}
	}
	findings, err := loadGroundTruth(filepath.Join(t.Dir, a.GroundTruth))
	if err != nil {
		return fmt.Errorf("bench: target %q %s: %w", t.Name, name, err)
	}
	// The hardened twin is the false-positive oracle: nothing should exist on it.
	if name == ArchetypeHardened && len(findings) > 0 {
		return fmt.Errorf("bench: target %q hardened: a hardened twin must have no findings (it is the false-positive oracle), has %d", t.Name, len(findings))
	}
	return nil
}

// GroundTruth returns the findings of a target's archetype.
func (t Target) GroundTruth(archetype string) ([]Finding, error) {
	a, ok := t.Archetypes[archetype]
	if !ok {
		return nil, fmt.Errorf("bench: target %q has no %s archetype", t.Name, archetype)
	}
	return loadGroundTruth(filepath.Join(t.Dir, a.GroundTruth))
}

func loadGroundTruth(path string) ([]Finding, error) {
	var gt groundTruth
	if err := readYAML(path, &gt); err != nil {
		return nil, err
	}
	ids := map[string]bool{}
	for i, f := range gt.Findings {
		if strings.TrimSpace(f.ID) == "" {
			return nil, fmt.Errorf("%s: finding %d has no id", filepath.Base(path), i)
		}
		if ids[f.ID] {
			return nil, fmt.Errorf("%s: duplicate finding id %q", filepath.Base(path), f.ID)
		}
		ids[f.ID] = true
		if strings.TrimSpace(f.Class) == "" {
			return nil, fmt.Errorf("%s: finding %q has no class", filepath.Base(path), f.ID)
		}
		if strings.TrimSpace(f.Asset) == "" {
			return nil, fmt.Errorf("%s: finding %q has no asset", filepath.Base(path), f.ID)
		}
		if !validSeverity(f.Severity) {
			return nil, fmt.Errorf("%s: finding %q severity %q is not one of %s", filepath.Base(path), f.ID, f.Severity, strings.Join(severities, ", "))
		}
		if f.ATTCK != "" {
			if _, err := attck.Validate(f.ATTCK); err != nil {
				return nil, fmt.Errorf("%s: finding %q attck %q: %w", filepath.Base(path), f.ID, f.ATTCK, err)
			}
		}
	}
	return gt.Findings, nil
}

func validSeverity(s string) bool {
	for _, v := range severities {
		if s == v {
			return true
		}
	}
	return false
}

func readYAML(path string, into any) error {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a benchmark catalogue path the operator points the loader at
	if err != nil {
		return err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(into); err != nil {
		return fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	return nil
}
