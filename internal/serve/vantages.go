package serve

import (
	"sort"
	"strings"

	"tester-harness/internal/sandbox"
)

// configuredVantages names every network vantage the configured sandboxes can
// act from, deduplicated and sorted. It is what the console lists even before
// an engagement captures anything.
func configuredVantages(configured map[string]sandbox.Config) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(configured))
	for _, cfg := range configured {
		v := strings.TrimSpace(sandbox.VantageForConfig(cfg))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}
