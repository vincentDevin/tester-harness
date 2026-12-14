package toolmap

import (
	"sort"

	"tester-harness/internal/attck"
)

// Accessors used only to check the embedded mapping.

func Mapped(tool string) bool { return len(toolTechniques[tool]) > 0 }

func ExercisedTechniques(tools []string) []string {
	seen := map[string]struct{}{}
	for _, t := range tools {
		for _, id := range toolTechniques[t] {
			seen[attck.Normalize(id)] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
