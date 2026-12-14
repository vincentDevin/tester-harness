package report

import (
	"fmt"
	"strings"

	"tester-harness/internal/bounty"
)

// ProfileBounty is one finding as a submission to a bug-bounty program: the
// asset as the program names it, a rating in its rubric, the steps that
// reproduce it, its impact and a fix, and what to check before submitting.
const ProfileBounty = "bounty"

const unrated = "the finding's severity: no rating from the program's rubric was chosen"

// bountyView keeps the submission and its finding.
func bountyView(rep Report) Report {
	out := Report{Engagement: rep.Engagement, GeneratedAt: rep.GeneratedAt, Submission: rep.Submission}
	for _, f := range rep.Findings {
		if f.ID == rep.Submission.FindingID {
			out.Findings = []Finding{f}
		}
	}
	return out
}

func writeSubmissionHead(b *strings.Builder, rep Report) {
	s, f := rep.Submission, rep.Findings[0]
	fmt.Fprintf(b, "# %s\n\n", nonEmpty(f.Title, "untitled finding"))
	program := "none: the engagement's authorization is not a bounty program"
	if s.Program != "" {
		program = s.Program
		if s.Platform != "" {
			program += " (" + s.Platform + ")"
		}
	}
	fmt.Fprintf(b, "**Program:** %s  \n", program)
	fmt.Fprintf(b, "**Asset:** %s  \n", submissionAsset(s, f))
	fmt.Fprintf(b, "**Severity:** %s, from %s  \n", s.Severity, s.SeverityBasis)
	if f.CVSSVector != "" || f.CVSSScore > 0 {
		fmt.Fprintf(b, "**CVSS:** %.1f `%s`  \n", f.CVSSScore, f.CVSSVector)
	}
	fmt.Fprintf(b, "**Finding:** #%d of engagement #%d, generated %s\n\n", f.ID, rep.Engagement.ID, ts(rep.GeneratedAt))
	b.WriteString("> " + determinismNotice + "\n\n")
	b.WriteString("## Summary\n\n" + nonEmpty(f.Description, "_No description was recorded with this finding._") + "\n\n")
}

// submissionAsset names the finding's target as the program does, and says
// so when the program excludes it or does not cover it.
func submissionAsset(s *Submission, f Finding) string {
	target := "`" + nonEmpty(f.Asset, "—") + "`"
	switch {
	case s.OutOfScope != nil:
		return fmt.Sprintf("%s is **out of the program's scope**: it lists `%s` (%s) as out of scope", target,
			s.OutOfScope.Value, s.OutOfScope.Type)
	case s.Asset != nil && s.Asset.Value == f.Asset:
		return fmt.Sprintf("%s (%s), as the program lists it", target, assetTerms(*s.Asset))
	case s.Asset != nil:
		return fmt.Sprintf("`%s` (%s), as the program lists it; the finding's target is %s", s.Asset.Value, assetTerms(*s.Asset), target)
	case s.Program != "":
		return target + ": **no in-scope asset of the program covers it**"
	}
	return target
}

// assetTerms is an asset's type and the program's cap on its severity.
func assetTerms(a bounty.Asset) string {
	if a.MaxSeverity == "" {
		return a.Type
	}
	return a.Type + ", max severity " + a.MaxSeverity
}

func writeSubmissionSteps(b *strings.Builder, rep Report) {
	s, f := rep.Submission, rep.Findings[0]
	b.WriteString("## Steps to reproduce\n\n")
	if len(s.Steps) == 0 {
		b.WriteString("No tool run or captured HTTP exchange is linked to this finding, so the proof below is all the record holds.\n\n")
	}
	for i, step := range s.Steps {
		fmt.Fprintf(b, "%d. %s\n", i+1, step)
	}
	if len(s.Steps) > 0 {
		b.WriteString("\n")
	}
	b.WriteString("**Proof.** " + nonEmpty(f.Proof, "_None was recorded with this finding._") + "\n\n")
}

func writeSubmissionImpact(b *strings.Builder, rep Report) {
	f := rep.Findings[0]
	b.WriteString("## Impact\n\n" + nonEmpty(f.Impact, "_No impact was recorded with this finding._") + "\n\n")
	b.WriteString("## Suggested fix\n\n" + nonEmpty(f.Remediation, "_No fix was recorded with this finding._") + "\n\n")
}

// writeBeforeSubmitting lists what would get the submission refused or
// marked a duplicate.
func writeBeforeSubmitting(b *strings.Builder, rep Report) {
	s := rep.Submission
	var checks []string
	switch {
	case s.Program == "":
		checks = append(checks, "The engagement's authorization is not a bounty program: check the program's scope and terms yourself.")
	case s.OutOfScope != nil:
		checks = append(checks, "The target is out of the program's scope: do not submit it.")
	case s.Asset == nil:
		checks = append(checks, "No in-scope asset of the program covers the target: check the program's scope before submitting.")
	case s.Asset.Eligible != nil && !*s.Asset.Eligible:
		checks = append(checks, "The program lists the asset as not eligible for a bounty: a report may be accepted without a reward.")
	}
	if s.SeverityBasis == unrated {
		checks = append(checks, "Rate it in the program's rubric: pass program_severity.")
	}
	for _, e := range s.Earlier {
		checks = append(checks, fmt.Sprintf("The same issue was recorded before on this target: finding #%d of engagement #%d (%s). "+
			"The program may already have it: check for an earlier submission.", e.ID, e.EngagementID, e.Status))
	}
	b.WriteString("## Before submitting\n\n")
	if len(checks) == 0 {
		b.WriteString("Nothing in the record stands in the way: the target is in the program's scope, the rating is the program's, " +
			"and the issue was not recorded before.\n")
	}
	for _, c := range checks {
		b.WriteString("- " + c + "\n")
	}
	b.WriteString("\n")
}
