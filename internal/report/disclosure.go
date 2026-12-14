package report

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"tester-harness/internal/findings"
)

// ProfileDisclosure is an advisory for a vendor or a coordinated disclosure:
// each finding that is not a false positive, with the products and versions
// it affects, its CVSS vector, a reproduction outline unless the proof of
// concept is withheld, and its mitigation; then the timeline and credits.
const ProfileDisclosure = "disclosure"

// ErrAdvisory is a timeline the advisory cannot use.
var ErrAdvisory = errors.New("report: timeline")

// NewAdvisory checks the operator's part of an advisory: every timeline entry
// needs a YYYY-MM-DD date and an event. The timeline is kept in date order.
func NewAdvisory(timeline []TimelineEntry, credits string, withholdPoC bool) (*Advisory, error) {
	for i, e := range timeline {
		if _, err := time.Parse(time.DateOnly, e.Date); err != nil {
			return nil, fmt.Errorf("%w: entry %d: date %q is not YYYY-MM-DD", ErrAdvisory, i+1, e.Date)
		}
		if strings.TrimSpace(e.Event) == "" {
			return nil, fmt.Errorf("%w: entry %d (%s) has no event", ErrAdvisory, i+1, e.Date)
		}
	}
	sorted := slices.Clone(timeline)
	slices.SortStableFunc(sorted, func(a, b TimelineEntry) int { return strings.Compare(a.Date, b.Date) })
	return &Advisory{Timeline: sorted, Credits: strings.TrimSpace(credits), WithholdPoC: withholdPoC}, nil
}

// disclosureView keeps what an advisory states, and drops the proof of
// concept when it is withheld, in either format.
func disclosureView(rep Report) Report {
	out := Report{Engagement: rep.Engagement, GeneratedAt: rep.GeneratedAt, Advisory: rep.Advisory}
	withhold := rep.Advisory != nil && rep.Advisory.WithholdPoC
	for _, f := range rep.Findings {
		if f.Status == findings.FalsePositive {
			continue
		}
		g := Finding{ID: f.ID, Title: f.Title, Severity: f.Severity, CVSSScore: f.CVSSScore, CVSSVector: f.CVSSVector,
			Asset: f.Asset, Status: f.Status, FixVerifiedAt: f.FixVerifiedAt, Description: f.Description,
			Remediation: f.Remediation, Affected: f.Affected}
		if !withhold {
			g.Proof, g.Evidence, g.Exchanges = f.Proof, f.Evidence, f.Exchanges
		}
		out.Findings = append(out.Findings, g)
	}
	return out
}

func writeAdvisoryHead(b *strings.Builder, rep Report) {
	e := rep.Engagement
	fmt.Fprintf(b, "# Security advisory — %s\n\n", nonEmpty(e.Name, "untitled engagement"))
	fmt.Fprintf(b, "**Target:** %s  \n", nonEmpty(e.Target, "—"))
	fmt.Fprintf(b, "**Engagement:** #%d  \n", e.ID)
	fmt.Fprintf(b, "**Generated:** %s\n\n", ts(rep.GeneratedAt))
	b.WriteString("> " + determinismNotice + "\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("This advisory covers no issues: none was recorded, or every one was a false positive.\n\n")
		return
	}
	fmt.Fprintf(b, "This advisory covers %d issue(s):\n\n", len(rep.Findings))
	for i, f := range rep.Findings {
		fmt.Fprintf(b, "%d. %s (%s)\n", i+1, nonEmpty(f.Title, "untitled finding"), nonEmpty(f.Severity, "unrated"))
	}
	b.WriteString("\n")
}

func writeAdvisories(b *strings.Builder, rep Report) {
	withhold := rep.Advisory != nil && rep.Advisory.WithholdPoC
	for i, f := range rep.Findings {
		fmt.Fprintf(b, "## %d. %s\n\n", i+1, nonEmpty(f.Title, "untitled finding"))
		b.WriteString("| Field | Value |\n|---|---|\n")
		fmt.Fprintf(b, "| Severity | %s |\n", nonEmpty(f.Severity, "unrated"))
		cvss := "not scored"
		if f.CVSSVector != "" || f.CVSSScore > 0 {
			cvss = fmt.Sprintf("%.1f `%s`", f.CVSSScore, f.CVSSVector)
		}
		fmt.Fprintf(b, "| CVSS | %s |\n", cvss)
		fmt.Fprintf(b, "| Affected | %s |\n", affected(f.Affected))
		fmt.Fprintf(b, "| Asset | %s |\n", nonEmpty(f.Asset, "—"))
		fmt.Fprintf(b, "| Status | %s |\n\n", findingStatus(f))
		b.WriteString("### Description\n\n" + nonEmpty(f.Description, "_No description was recorded._") + "\n\n")
		b.WriteString("### Reproduction outline\n\n")
		if withhold {
			b.WriteString("Withheld: the proof of concept is not published in this advisory.\n\n")
		} else {
			writeOutline(b, f)
		}
		b.WriteString("### Mitigation\n\n" + nonEmpty(f.Remediation, "_No mitigation was recorded._") + "\n\n")
	}
}

// affected names the products and versions, or says they are not
// established: only a promoted CVE match establishes them.
func affected(list []AffectedProduct) string {
	if len(list) == 0 {
		return "not established"
	}
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = strings.TrimSpace(a.Product+" "+a.Version) + " (" + a.CVE + ")"
	}
	return cell(strings.Join(out, "; "))
}

// writeOutline outlines how the issue was shown: the tools that ran, the
// requests the finding cites, and the proof.
func writeOutline(b *strings.Builder, f Finding) {
	if len(f.Evidence) == 0 && len(f.Exchanges) == 0 && f.Proof == "" {
		b.WriteString("_Nothing in the record outlines how it was shown._\n\n")
		return
	}
	if len(f.Evidence) > 0 {
		tools := make([]string, len(f.Evidence))
		for i, ev := range f.Evidence {
			tools[i] = fmt.Sprintf("`%s` (tool run #%d)", nonEmpty(ev.Tool, "unknown tool"), ev.ToolRunID)
		}
		b.WriteString("- Tools: " + strings.Join(tools, ", ") + "\n")
	}
	for _, x := range f.Exchanges {
		b.WriteString("- Request: " + exchangeSummary(x) + "\n")
	}
	if f.Proof != "" {
		b.WriteString("- Proof: " + f.Proof + "\n")
	}
	b.WriteString("\n")
}

func writeTimeline(b *strings.Builder, rep Report) {
	b.WriteString("## Timeline\n\n")
	if rep.Advisory == nil || len(rep.Advisory.Timeline) == 0 {
		b.WriteString("No timeline was given.\n\n")
		return
	}
	b.WriteString("| Date | Event |\n|---|---|\n")
	for _, e := range rep.Advisory.Timeline {
		fmt.Fprintf(b, "| %s | %s |\n", e.Date, cell(e.Event))
	}
	b.WriteString("\n")
}

// writeCredits writes nothing when no credits were given.
func writeCredits(b *strings.Builder, rep Report) {
	if rep.Advisory == nil || rep.Advisory.Credits == "" {
		return
	}
	b.WriteString("## Credits\n\n" + rep.Advisory.Credits + "\n\n")
}
