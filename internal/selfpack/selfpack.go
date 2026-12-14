// Package selfpack renders tester-harness's own detection signatures from its
// declared footprint, so a defender can detect the harness by design. The rules
// are generated from the opsec profile's machine-readable indicators — the same
// data the binary carries — and a test re-renders and compares the committed
// pack, so a published signature cannot drift from the binary. The only
// detection rules this repository tracks are these, the harness's own.
package selfpack

import (
	"embed"
	"fmt"
	"sort"
	"strings"

	"tester-harness/internal/attck"
	"tester-harness/internal/opsecprofile"
)

//go:embed pack
var packFS embed.FS

// OwnRule is one rendered signature for the harness's own footprint.
type OwnRule struct {
	ID     string `json:"id"`
	Format string `json:"format"`
	Path   string `json:"path"`
	Body   string `json:"body"`
	// Signal is the opsec-profile signal the rule detects, and Kind the
	// indicator kind it matches on.
	Signal string `json:"signal"`
	Kind   string `json:"kind"`
}

// PostureRow says, for one own rule, under which opsec postures it still
// fires: a posture that normalizes the user agent removes that tell.
type PostureRow struct {
	Rule  OwnRule         `json:"rule"`
	Fires map[string]bool `json:"fires"`
}

// sigmaTarget maps an indicator kind to the Sigma log source category and the
// event field a rule matches on. Kinds with no mapping do not render (a timing
// cadence or a file artifact is not a single-field log match).
func sigmaTarget(kind string) (category, field string, ok bool) {
	switch kind {
	case opsecprofile.IndicatorUserAgent:
		return "webserver", "user_agent", true
	case opsecprofile.IndicatorURIPath:
		return "webserver", "uri", true
	case opsecprofile.IndicatorHeader:
		return "webserver", "header", true
	case opsecprofile.IndicatorDNSName:
		return "dns", "dns_name", true
	case opsecprofile.IndicatorH2Fingerprint:
		return "proxy", "h2_fingerprint", true
	default:
		return "", "", false
	}
}

// SigmaRules renders the harness's own Sigma signatures from the opsec profile,
// sorted by id and deterministic for the same profile.
func SigmaRules() []OwnRule {
	var out []OwnRule
	for _, s := range opsecprofile.All() {
		for _, ind := range s.Indicators {
			category, field, ok := sigmaTarget(ind.Kind)
			if !ok || ind.Pattern == "" {
				continue
			}
			out = append(out, OwnRule{
				ID:     "harness-" + s.ID,
				Format: "sigma",
				Path:   "pack/sigma/harness-" + s.ID + ".yml",
				Body:   renderSigma("harness-"+s.ID, s, category, field, ind.Pattern),
				Signal: s.ID,
				Kind:   ind.Kind,
			})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// PostureTable is the own pack against every opsec posture, one row per rule.
func PostureTable() []PostureRow {
	rules := SigmaRules()
	out := make([]PostureRow, 0, len(rules))
	for _, r := range rules {
		row := PostureRow{Rule: r, Fires: map[string]bool{}}
		for _, name := range opsecprofile.Postures() {
			p, _ := opsecprofile.PostureFor(name)
			row.Fires[name] = !(r.Kind == opsecprofile.IndicatorUserAgent && p.NormalizeUA)
		}
		out = append(out, row)
	}
	return out
}

// renderSigma produces a canonical Sigma rule body. The format is fixed (not a
// YAML marshaller) so re-rendering is byte-stable.
func renderSigma(id string, s opsecprofile.Signal, category, field, pattern string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "title: %s\n", yamlDQ("tester-harness: "+s.ID))
	fmt.Fprintf(&b, "id: %s\n", id)
	b.WriteString("status: stable\n")
	fmt.Fprintf(&b, "description: %s\n", yamlDQ(s.Signal))
	b.WriteString("author: tester-harness (generated from the opsec profile)\n")
	b.WriteString("logsource:\n")
	fmt.Fprintf(&b, "    category: %s\n", category)
	b.WriteString("detection:\n")
	b.WriteString("    sel:\n")
	fmt.Fprintf(&b, "        %s|re: '%s'\n", field, pattern)
	b.WriteString("    condition: sel\n")
	if tech := attck.Normalize(s.Technique); tech != "" {
		b.WriteString("tags:\n")
		fmt.Fprintf(&b, "    - attack.%s\n", strings.ToLower(tech))
	}
	return b.String()
}

// yamlDQ renders s as a YAML double-quoted scalar, so a value with a colon,
// quote or backslash stays a single scalar.
func yamlDQ(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`)
	return `"` + r.Replace(s) + `"`
}

// Readme returns the committed pack README, served alongside the rules; empty
// if it is somehow absent.
func Readme() string {
	b, err := packFS.ReadFile("pack/README.md")
	if err != nil {
		return ""
	}
	return string(b)
}
