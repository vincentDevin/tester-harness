package toolmap

import (
	"path/filepath"
	"testing"

	"tester-harness/internal/attck"
	"tester-harness/internal/config"
)

func TestEveryTechniqueIDValidInDataset(t *testing.T) {
	for tool, ids := range toolTechniques {
		if len(ids) == 0 {
			t.Errorf("%s: empty technique list — omit the tool instead of mapping it to nothing", tool)
		}
		for _, id := range ids {
			if _, err := attck.Validate(id); err != nil {
				t.Errorf("%s: technique %q invalid in ATT&CK v%s: %v", tool, id, attck.DatasetVersion, err)
			}
		}
	}
}

func TestMappedToolsExist(t *testing.T) {
	tools, _, err := config.LoadToolsFromDir(filepath.Join("..", "..", "..", "tools"))
	if err != nil {
		t.Fatalf("load tools dir: %v", err)
	}
	exist := map[string]bool{}
	for _, tc := range tools {
		exist[tc.Name] = true
	}
	for tool := range toolTechniques {
		if !exist[tool] {
			t.Errorf("mapped tool %q has no tools/%s.yaml (name drift?)", tool, tool)
		}
	}
}

func TestTechniquesSortedNormalizedAndNilForUnknown(t *testing.T) {
	got := Techniques("nmap")
	want := []string{"T1018", "T1046", "T1595.001"}
	if !equal(got, want) {
		t.Fatalf("Techniques(nmap) = %v, want %v", got, want)
	}
	if Techniques("does-not-exist") != nil {
		t.Error("unmapped tool should return nil")
	}
	if !Mapped("nmap") || Mapped("ghidra") {
		t.Error("Mapped() disagrees with the map")
	}
}

func TestExercisedTechniquesUnion(t *testing.T) {
	got := ExercisedTechniques([]string{"nmap", "masscan", "unknown-tool"})
	want := []string{"T1018", "T1046", "T1595.001"}
	if !equal(got, want) {
		t.Fatalf("union = %v, want %v", got, want)
	}
}

func equal(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestAllNormalizedCopy(t *testing.T) {
	all := All()
	if len(all) != len(toolTechniques) {
		t.Fatalf("All() has %d tools, want %d", len(all), len(toolTechniques))
	}
	if !equal(all["nmap"], Techniques("nmap")) {
		t.Errorf("All()[nmap] = %v, want %v", all["nmap"], Techniques("nmap"))
	}
	all["nmap"][0] = "mutated"
	if Techniques("nmap")[0] == "mutated" {
		t.Error("All() must return a copy")
	}
}
