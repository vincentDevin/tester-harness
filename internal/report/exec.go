package report

import (
	"fmt"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/findings"
	"tester-harness/internal/priority"
)

// ProfileExec is one to two pages for decision makers: who authorized the
// testing and how firmly, what needs action and why, what was verified fixed,
// and what remains. It carries no evidence and no tool names.
const ProfileExec = "exec"

const noAuthorization = "**No signed client authorization is recorded for this engagement.** " +
	"This report should not be treated as evidence of authorized testing.\n\n"

// execView keeps what the exec profile shows, so neither format carries
// evidence, tool runs or the testers' working detail.
func execView(rep Report) Report {
	out := Report{Engagement: rep.Engagement, Narrative: rep.Narrative, GeneratedAt: rep.GeneratedAt,
		Authorization: rep.Authorization, Retest: rep.Retest, Findings: make([]Finding, len(rep.Findings))}
	for i, f := range rep.Findings {
		out.Findings[i] = Finding{ID: f.ID, Title: f.Title, Severity: f.Severity, Asset: f.Asset, Status: f.Status,
			Priority: f.Priority, PriorityRationale: f.PriorityRationale, Description: f.Description,
			Remediation: f.Remediation, Owner: f.Owner, DueDate: f.DueDate, FixVerifiedAt: f.FixVerifiedAt}
	}
	return out
}

func writeAuthorizationBrief(b *strings.Builder, rep Report) {
	b.WriteString("## Authorization\n\n")
	a := rep.Authorization
	if a == nil {
		b.WriteString(noAuthorization)
		return
	}
	fmt.Fprintf(b, "Testing was carried out under **%s**, authorized by **%s**, %s.\n\n",
		nonEmpty(a.Title, "an untitled authorization"), nonEmpty(a.ClientName, "an unnamed client"), assurance(a))
}

// assurance states how firmly an authorization is attested, never implying a
// signature where there is only a typed name.
func assurance(a *AuthorizationSummary) string {
	on := "—"
	if a.AttestedAt != nil {
		on = a.AttestedAt.UTC().Format(time.DateOnly)
	}
	switch {
	case a.AttestedBy == "" && a.Assurance == "":
		return "but **nobody has attested it**"
	case a.Assurance == pgdb.AssuranceSigned:
		return fmt.Sprintf("signed by %s on %s (operator signature verified)", nonEmpty(a.AttestedBy, "an unnamed operator"), on)
	default:
		return fmt.Sprintf("attested by %s on %s (a typed name, not a signature)", a.AttestedBy, on)
	}
}

func writeSummaryBrief(b *strings.Builder, rep Report) {
	b.WriteString("## Executive summary\n\n")
	writeNarrative(b, rep.Narrative.ExecutiveSummary, rep.Narrative)
	b.WriteString("Findings still open or confirmed, by priority:\n\n")
	writeDecisionCounts(b, rep.Findings)
}

// writeActNow states each finding to remediate now, impact first.
func writeActNow(b *strings.Builder, rep Report) {
	b.WriteString("## Act now\n\n")
	n := 0
	for _, f := range rep.Findings {
		if !findings.Active(f.Status) || outcomeOf(f) != priority.OutcomeAct {
			continue
		}
		n++
		fmt.Fprintf(b, "### %d. %s\n\n", n, nonEmpty(f.Title, "untitled finding"))
		if f.Description != "" {
			b.WriteString(f.Description + "\n\n")
		}
		fmt.Fprintf(b, "**Where.** %s, severity %s.\n\n", nonEmpty(f.Asset, "—"), nonEmpty(f.Severity, "unrated"))
		fmt.Fprintf(b, "**Why now.** %s\n\n", f.PriorityRationale)
		if f.Remediation != "" {
			b.WriteString("**Fix.** " + f.Remediation + "\n\n")
		}
		if f.Owner != "" || f.DueDate != nil {
			due := "no due date"
			if f.DueDate != nil {
				due = "due " + f.DueDate.UTC().Format(time.DateOnly)
			}
			fmt.Fprintf(b, "**Owner.** %s, %s.\n\n", nonEmpty(f.Owner, "unassigned"), due)
		}
	}
	if n == 0 {
		b.WriteString("No finding needs action now.\n\n")
	}
}

// writeVerifiedFixed lists the fixes a retest verified; a claimed fix is
// counted apart and never as fixed.
func writeVerifiedFixed(b *strings.Builder, rep Report) {
	b.WriteString("## Verified fixed\n\n")
	verified, claimed := 0, 0
	for _, f := range rep.Findings {
		switch {
		case f.Status != findings.Remediated:
		case f.FixVerifiedAt == nil:
			claimed++
		default:
			verified++
			fmt.Fprintf(b, "- %s (%s), verified by a retest on %s\n", nonEmpty(f.Title, "untitled finding"),
				nonEmpty(f.Asset, "—"), f.FixVerifiedAt.UTC().Format(time.DateOnly))
		}
	}
	if verified == 0 {
		b.WriteString("No fix has been verified by a retest.\n")
	}
	b.WriteString("\n")
	if claimed > 0 {
		fmt.Fprintf(b, "%d claimed fix(es) have not been verified by a retest, so they are not counted as fixed.\n\n", claimed)
	}
}

// writeRemaining lists the other findings still open or confirmed, each
// with its decision and the inputs it was made from.
func writeRemaining(b *strings.Builder, rep Report) {
	b.WriteString("## What remains\n\n")
	n := 0
	for _, f := range rep.Findings {
		if !findings.Active(f.Status) || outcomeOf(f) == priority.OutcomeAct {
			continue
		}
		n++
		why := "priority not computed"
		if outcomeOf(f) != "" {
			why = f.PriorityRationale
		}
		fmt.Fprintf(b, "- **%s** (%s): %s\n", nonEmpty(f.Title, "untitled finding"), nonEmpty(f.Asset, "—"), why)
	}
	if n == 0 {
		b.WriteString("Nothing else is open.\n")
	}
	b.WriteString("\n")
}
