package report

import (
	"fmt"
	"strings"
	"time"
)

// ProfileTicket is one finding as a remediation ticket for the team that
// fixes it: its priority and why, the asset, the remediation, and where its
// evidence is kept. It carries no proof, tool output, arguments or requests.
const ProfileTicket = "ticket"

// ticketView keeps the ticket's finding, its evidence only by address.
func ticketView(rep Report) Report {
	out := Report{Engagement: rep.Engagement, GeneratedAt: rep.GeneratedAt, Submission: &Submission{FindingID: rep.Submission.FindingID}}
	for _, f := range rep.Findings {
		if f.ID != rep.Submission.FindingID {
			continue
		}
		g := Finding{ID: f.ID, Title: f.Title, Severity: f.Severity, Asset: f.Asset, Status: f.Status, Priority: f.Priority,
			PriorityRationale: f.PriorityRationale, Remediation: f.Remediation, Owner: f.Owner, DueDate: f.DueDate,
			FixVerifiedAt: f.FixVerifiedAt, Screenshots: f.Screenshots}
		for _, ev := range f.Evidence {
			g.Evidence = append(g.Evidence, EvidenceRef{ToolRunID: ev.ToolRunID, Tool: ev.Tool, SHA256: ev.SHA256, CapturedAt: ev.CapturedAt})
		}
		for _, x := range f.Exchanges {
			g.Exchanges = append(g.Exchanges, ExchangeRef{ID: x.ID, SHA256: x.SHA256, CapturedAt: x.CapturedAt})
		}
		out.Findings = []Finding{g}
	}
	return out
}

func writeTicket(b *strings.Builder, rep Report) {
	f := rep.Findings[0]
	fmt.Fprintf(b, "# %s\n\n", nonEmpty(f.Title, "untitled finding"))
	priority := priorityLabel(f)
	if outcomeOf(f) != "" {
		priority += ", " + f.PriorityRationale
	}
	fmt.Fprintf(b, "**Priority:** %s  \n", priority)
	fmt.Fprintf(b, "**Severity:** %s  \n", nonEmpty(f.Severity, "unrated"))
	fmt.Fprintf(b, "**Asset:** `%s`  \n", nonEmpty(f.Asset, "—"))
	fmt.Fprintf(b, "**Status:** %s  \n", findingStatus(f))
	if f.Owner != "" || f.DueDate != nil {
		due := "no due date"
		if f.DueDate != nil {
			due = "due " + f.DueDate.UTC().Format(time.DateOnly)
		}
		fmt.Fprintf(b, "**Owner:** %s, %s  \n", nonEmpty(f.Owner, "unassigned"), due)
	}
	fmt.Fprintf(b, "**Finding:** #%d of engagement #%d, generated %s\n\n", f.ID, rep.Engagement.ID, ts(rep.GeneratedAt))
	b.WriteString("> " + determinismNotice + "\n\n")
	b.WriteString("## Remediation\n\n" + nonEmpty(f.Remediation, "_No remediation was recorded with this finding._") + "\n\n")

	b.WriteString("## Evidence\n\n")
	if len(f.Evidence) == 0 && len(f.Exchanges) == 0 && len(f.Screenshots) == 0 {
		b.WriteString("No evidence is attached to this finding.\n\n")
		return
	}
	b.WriteString("The evidence stays in the harness; these addresses identify it:\n\n")
	for _, ev := range f.Evidence {
		fmt.Fprintf(b, "- %s: tool run #%d (`%s`)\n", address(ev.SHA256), ev.ToolRunID, nonEmpty(ev.Tool, "unknown tool"))
	}
	for _, x := range f.Exchanges {
		fmt.Fprintf(b, "- %s: captured HTTP exchange #%d\n", address(x.SHA256), x.ID)
	}
	for _, s := range f.Screenshots {
		fmt.Fprintf(b, "- %s: screenshot\n", address(s.SHA256))
	}
	b.WriteString("\n")
}

// address is an evidence blob's address, or says the output was not kept.
func address(sha string) string {
	if sha == "" {
		return "_no output kept_"
	}
	return "`sha256:" + sha + "`"
}
