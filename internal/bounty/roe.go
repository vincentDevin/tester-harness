package bounty

import (
	"cmp"
	"encoding/json"
	"fmt"
	"strings"

	"tester-harness/internal/intercept"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

// prohibitedTools are the tool rules each prohibition suggests for a draft
// RoE: a deny for testing the program forbids, an ask for testing a person
// approves run by run. Physical access and data exfiltration have no tool to
// deny; the narrative carries them.
var prohibitedTools = map[string]struct {
	action intercept.Action
	tools  []string
	reason string
}{
	ProhibitDoS: {intercept.Deny, []string{"ab", "hping3", "mausezahn", "siege", "slowhttptest", "slowloris", "t50", "thc-ssl-dos", "wrk"},
		"the bounty program prohibits denial of service"},
	ProhibitBruteForce: {intercept.Deny, []string{"hydra", "medusa", "ncrack", "patator"},
		"the bounty program prohibits brute-forcing credentials"},
	ProhibitAutomated: {intercept.Ask, []string{"autorecon", "dalfox", "dirb", "dirsearch", "feroxbuster", "ffuf", "gobuster", "jaeles",
		"masscan", "nikto", "nuclei", "sqlmap", "wfuzz", "wpscan", "xsser", "zap"},
		"the bounty program restricts automated scanning: approve each run"},
	ProhibitSocialEng: {intercept.Deny, []string{"evilginx2", "gophish", "king-phisher", "setoolkit"},
		"the bounty program prohibits social engineering"},
}

// DraftRoE suggests Rules of Engagement for testing under an imported
// program: its scope, a tool rule for each tool its prohibitions name, and a
// narrative of its rules as written, what no tool rule can hold, the classes
// it excludes and the assets the gate cannot enforce. It is a draft for the
// operator to edit and sign.
func DraftRoE(p Imported, scope sandbox.TargetScope) (roe.Document, string, error) {
	raw, err := json.Marshal(scope)
	if err != nil {
		return roe.Document{}, "", err
	}
	doc := roe.Document{SchemaVersion: roe.SchemaVersion, Scope: raw}
	var unenforced []string
	for _, x := range p.Prohibited {
		r, ok := prohibitedTools[x]
		if !ok {
			unenforced = append(unenforced, x)
			continue
		}
		for _, t := range r.tools {
			doc.Tools = append(doc.Tools, roe.ToolRule{MatchType: intercept.MatchTool, Pattern: t, Action: r.action, Reason: r.reason})
		}
	}
	return doc, narrative(p, unenforced), nil
}

func narrative(p Imported, unenforced []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Testing under the bug-bounty program %s", cmp.Or(p.Name, "named by this authorization's client"))
	if p.Platform != "" {
		fmt.Fprintf(&b, " on %s", p.Platform)
	}
	if p.URL != "" {
		fmt.Fprintf(&b, " (%s)", p.URL)
	}
	b.WriteString(".\n")
	section := func(title string, lines []string) {
		if len(lines) == 0 {
			return
		}
		fmt.Fprintf(&b, "\n%s:\n", title)
		for _, l := range lines {
			fmt.Fprintf(&b, "- %s\n", l)
		}
	}
	var in, out []string
	for _, u := range p.Unsupported {
		line := fmt.Sprintf("%s (%s)", u.Asset.Value, u.Reason)
		if u.InScope {
			in = append(in, line)
		} else {
			out = append(out, line)
		}
	}
	section("Program rules, as written", p.Rules)
	section("Prohibited, with no tool rule to hold it: keep to it by hand", unenforced)
	section("Vulnerability classes the program excludes", p.ExcludedVulnTypes)
	section("In scope, but not enforced by the harness: test only as the program allows", in)
	section("Out of scope, but not denied by the harness: stay off them", out)
	return b.String()
}
