package report

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/findings"
	"tester-harness/internal/priority"
	"tester-harness/internal/sandbox"
)

const (
	FormatMarkdown = "markdown"
	FormatJSON     = "json"
)

const determinismNotice = "All findings data in this report — severity, CVSS, ATT&CK mapping, affected asset, " +
	"evidence, and scope — is read directly from the engagement record. No language model produced, altered, " +
	"or re-ranked it, and the same engagement renders identically every time. Narrative prose is the only " +
	"model-drafted content, is marked as such, and is editable."

type CoreReporter struct{}

func NewCoreReporter() *CoreReporter { return &CoreReporter{} }

var _ Reporter = (*CoreReporter)(nil)

func (r *CoreReporter) Formats() []string { return []string{FormatMarkdown, FormatJSON} }

// Profiles are the built-in profiles' names, sorted.
func (r *CoreReporter) Profiles() []string { return profileNames() }

func (r *CoreReporter) Render(_ context.Context, w io.Writer, rep Report, format, profileName string) error {
	p, err := lookupProfile(profileName)
	if err != nil {
		return err
	}
	if rep, err = p.apply(rep); err != nil {
		return err
	}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case FormatMarkdown, "":
		return renderMarkdown(w, rep, p)
	case FormatJSON:
		return renderJSON(w, rep)
	default:
		return fmt.Errorf("%w %q (have %s)",
			ErrUnsupportedFormat, format, strings.Join(r.Formats(), ", "))
	}
}

type jsonReport struct {
	Notice string `json:"determinism_notice"`
	Report Report `json:"report"`
}

func renderJSON(w io.Writer, rep Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")

	if err := enc.Encode(jsonReport{Notice: determinismNotice, Report: rep}); err != nil {
		return fmt.Errorf("report: encode json: %w", err)
	}
	return nil
}

func ts(t time.Time) string {
	if t.IsZero() {
		return "—"
	}
	return t.UTC().Format(time.RFC3339)
}

func renderMarkdown(w io.Writer, rep Report, p profile) error {
	var b strings.Builder
	for _, write := range p.sections {
		write(&b, rep)
	}
	if _, err := io.WriteString(w, b.String()); err != nil {
		return fmt.Errorf("report: write markdown: %w", err)
	}
	return nil
}

// writeTitle names the report and its engagement, then states that no model
// touched the findings.
func writeTitle(b *strings.Builder, rep Report) {
	e := rep.Engagement
	kind := "Security assessment"
	if rep.Retest != nil {
		kind = "Remediation verification"
	}
	fmt.Fprintf(b, "# %s — %s\n\n", kind, nonEmpty(e.Name, "untitled engagement"))
	fmt.Fprintf(b, "**Target:** %s  \n", nonEmpty(e.Target, "—"))
	fmt.Fprintf(b, "**Engagement:** #%d  \n", e.ID)
	fmt.Fprintf(b, "**Status:** %s  \n", nonEmpty(e.Status, "—"))
	fmt.Fprintf(b, "**Started:** %s  \n", ts(e.StartedAt))
	if e.FinishedAt != nil {
		fmt.Fprintf(b, "**Finished:** %s  \n", ts(*e.FinishedAt))
	}
	fmt.Fprintf(b, "**Generated:** %s\n\n", ts(rep.GeneratedAt))

	b.WriteString("> " + determinismNotice + "\n\n")
}

func writeExecutiveSummary(b *strings.Builder, rep Report) {
	b.WriteString("## Executive summary\n\n")
	writeNarrative(b, rep.Narrative.ExecutiveSummary, rep.Narrative)
	writeEvidenceGradeTable(b, rep.Findings)
	writeDecisionCounts(b, rep.Findings)
	writeSeverityTable(b, rep.Findings)
}

func writeMethodology(b *strings.Builder, rep Report) {
	b.WriteString("## Methodology\n\n")
	writeNarrative(b, rep.Narrative.Methodology, rep.Narrative)
}

func writeFindings(b *strings.Builder, rep Report) {
	b.WriteString("## Findings\n\n")
	if len(rep.Findings) == 0 {
		b.WriteString("No findings were recorded for this engagement.\n\n")
	}
	for i, f := range rep.Findings {
		writeFinding(b, i+1, f)
	}
}

// writeConclusion writes nothing when there is no concluding narrative.
func writeConclusion(b *strings.Builder, rep Report) {
	if rep.Narrative.Conclusion == "" {
		return
	}
	b.WriteString("## Conclusion\n\n")
	writeNarrative(b, rep.Narrative.Conclusion, rep.Narrative)
}

func writeNarrative(b *strings.Builder, text string, n Narrative) {
	if strings.TrimSpace(text) == "" {
		b.WriteString("_No narrative has been drafted for this section._\n\n")
		return
	}
	b.WriteString(text)
	b.WriteString("\n\n")
	switch {
	case n.Edited:
		b.WriteString("_Narrative drafted by a language model and reviewed by a human._\n\n")
	case n.Model != "":
		fmt.Fprintf(b, "_Narrative drafted by %s and NOT yet reviewed by a human._\n\n", n.Model)
	default:
		b.WriteString("_Narrative drafted by a language model and NOT yet reviewed by a human._\n\n")
	}
}

// outcomeAsks is what each priority decision asks of the client.
var outcomeAsks = map[priority.Outcome]string{
	priority.OutcomeAct:    "remediate now",
	priority.OutcomeAttend: "remediate ahead of the normal cycle; escalate",
	priority.OutcomeTrack:  "remediate in the normal cycle; reassess if the signals change",
}

// writeEvidenceGradeTable leads the findings summary with how well established
// each finding is, independent of severity and priority.
func writeEvidenceGradeTable(b *strings.Builder, all []Finding) {
	if len(all) == 0 {
		return
	}
	counts := map[string]int{}
	for _, f := range all {
		counts[evidenceGradeKey(f.EvidenceGrade)]++
	}
	b.WriteString("| Evidence grade | Findings |\n|---|---|\n")
	for _, g := range findings.EvidenceGrades {
		fmt.Fprintf(b, "| %s | %d |\n", evidenceGradeLabel(g), counts[g])
	}
	b.WriteString("\n")
}

func evidenceGradeKey(grade string) string {
	for _, g := range findings.EvidenceGrades {
		if strings.EqualFold(strings.TrimSpace(grade), g) {
			return g
		}
	}
	return findings.GradeNotEstablished
}

func evidenceGradeLabel(grade string) string {
	switch evidenceGradeKey(grade) {
	case findings.GradeVerified:
		return "Verified"
	case findings.GradeCorrelated:
		return "Correlated"
	case findings.GradeReported:
		return "Reported"
	default:
		return "Not established"
	}
}

// writeDecisionCounts counts the findings that still count, open or
// confirmed, by their stored priority decision.
func writeDecisionCounts(b *strings.Builder, all []Finding) {
	counts := map[priority.Outcome]int{}
	for _, f := range all {
		if findings.Active(f.Status) {
			counts[outcomeOf(f)]++
		}
	}
	b.WriteString("| Priority | Findings | What it asks for |\n|---|---|---|\n")
	for _, o := range []priority.Outcome{priority.OutcomeAct, priority.OutcomeAttend, priority.OutcomeTrack} {
		fmt.Fprintf(b, "| %s | %d | %s |\n", strings.ToUpper(string(o)), counts[o], outcomeAsks[o])
	}
	if n := counts[""]; n > 0 {
		fmt.Fprintf(b, "| not computed | %d | no priority decision is stored for them |\n", n)
	}
	b.WriteString("\n")
}

// outcomeOf is a finding's stored priority decision; none, or one this
// build does not know, is the empty outcome.
func outcomeOf(f Finding) priority.Outcome {
	if o := priority.Outcome(f.Priority); o.Rank() > 0 {
		return o
	}
	return ""
}

func priorityLabel(f Finding) string {
	if o := outcomeOf(f); o != "" {
		return strings.ToUpper(string(o))
	}
	return "not computed"
}

// writeSeverityTable counts the findings that still count, open or
// confirmed, by severity; fixed and set-aside ones get one line of their own.
func writeSeverityTable(b *strings.Builder, all []Finding) {
	order := []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"}
	counts := map[string]int{}
	var other, closed int
	active := make([]Finding, 0, len(all))
	for _, f := range all {
		if !findings.Active(f.Status) {
			closed++
			continue
		}
		active = append(active, f)
	}
	for _, f := range active {
		key := strings.ToUpper(f.Severity)
		if severityRank(key) == 5 {
			other++
			continue
		}
		if key == "INFORMATIONAL" {
			key = "INFO"
		}
		counts[key]++
	}

	b.WriteString("| Severity | Findings |\n|---|---|\n")
	for _, s := range order {
		fmt.Fprintf(b, "| %s | %d |\n", s, counts[s])
	}
	if other > 0 {
		fmt.Fprintf(b, "| (unclassified) | %d |\n", other)
	}
	fmt.Fprintf(b, "| **Total** | **%d** |\n\n", len(active))
	if closed > 0 {
		fmt.Fprintf(b, "%d more finding(s) were fixed or set aside and are not counted above.\n\n", closed)
	}
}

func writeScope(b *strings.Builder, rep Report) {
	s := rep.Scope
	b.WriteString("## Scope\n\n")
	if len(s.Hostnames) == 0 && len(s.CIDRs) == 0 && len(s.URLs) == 0 {
		b.WriteString("No scope restrictions were recorded for this engagement.\n\n")
	} else {
		b.WriteString("**In scope**\n\n")
		writeBullets(b, "Hostnames", s.Hostnames)
		writeBullets(b, "Networks", s.CIDRs)
		writeBullets(b, "URLs", s.URLs)
	}

	b.WriteString("**Out of scope**\n\n")
	if len(s.OutOfScope) == 0 {
		b.WriteString("- No exclusions were recorded.\n\n")
	} else {
		for _, x := range s.OutOfScope {
			fmt.Fprintf(b, "- %s\n", x)
		}
		b.WriteString("\n")
	}

	b.WriteString("**In scope but not executed**\n\n")
	if len(s.NotRun) == 0 {
		b.WriteString("- None; every in-scope test recorded as planned was executed.\n\n")
	} else {
		keys := make([]string, 0, len(s.NotRun))
		for k := range s.NotRun {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(b, "- %s — %s\n", k, s.NotRun[k])
		}
		b.WriteString("\n")
	}
}

func writeBullets(b *strings.Builder, label string, items []string) {
	if len(items) == 0 {
		return
	}
	fmt.Fprintf(b, "- %s:\n", label)
	for _, i := range items {
		fmt.Fprintf(b, "  - `%s`\n", i)
	}
	b.WriteString("\n")
}

func writeFinding(b *strings.Builder, n int, f Finding) {
	fmt.Fprintf(b, "### %d. %s\n\n", n, nonEmpty(f.Title, "untitled finding"))
	fmt.Fprintf(b, "| Field | Value |\n|---|---|\n")
	fmt.Fprintf(b, "| Priority | %s |\n", priorityLabel(f))
	fmt.Fprintf(b, "| Severity | %s |\n", nonEmpty(f.Severity, "—"))
	fmt.Fprintf(b, "| Status | %s |\n", findingStatus(f))
	fmt.Fprintf(b, "| Evidence grade | %s |\n", evidenceGradeLabel(f.EvidenceGrade))
	if f.Owner != "" {
		fmt.Fprintf(b, "| Owner | %s |\n", cell(f.Owner))
	}
	if f.RecordedBy != "" {
		fmt.Fprintf(b, "| Recorded by | %s |\n", cell(f.RecordedBy))
	}
	fmt.Fprintf(b, "| Asset | %s |\n", nonEmpty(f.Asset, "—"))
	if f.AssetClass != "" {
		fmt.Fprintf(b, "| Asset class | %s |\n", f.AssetClass)
	}
	if f.CVSSVector != "" || f.CVSSScore > 0 {
		fmt.Fprintf(b, "| CVSS | %.1f `%s` |\n", f.CVSSScore, f.CVSSVector)
	}
	if f.ATTCKTechniqueID != "" {
		fmt.Fprintf(b, "| ATT&CK | %s |\n", f.ATTCKTechniqueID)
	}
	if f.DueDate != nil {
		fmt.Fprintf(b, "| Due | %s |\n", f.DueDate.UTC().Format("2006-01-02"))
	}
	if f.RetestStatus != "" {
		fmt.Fprintf(b, "| Retest | %s |\n", retestLabel(f.RetestStatus))
	}
	if f.RetestDetail != "" {
		fmt.Fprintf(b, "| Retest detail | %s |\n", cell(f.RetestDetail))
	}
	if len(f.RetestExecutions) > 0 {
		fmt.Fprintf(b, "| Retest ran | %s |\n", codeList(f.RetestExecutions))
	}
	fmt.Fprintf(b, "| Finding ID | %d |\n", f.ID)
	b.WriteString("\n")

	if f.PriorityRationale != "" {
		fmt.Fprintf(b, "**Priority.** %s\n\n", f.PriorityRationale)
	}
	if f.Description != "" {
		b.WriteString(f.Description + "\n\n")
	}
	if f.Impact != "" {
		b.WriteString("**Impact.** " + f.Impact + "\n\n")
	}
	if f.Proof != "" {
		b.WriteString("**Proof.** " + f.Proof + "\n\n")
	}
	if f.Remediation != "" {
		b.WriteString("**Remediation.** " + f.Remediation + "\n\n")
	}
	if f.Status == "accepted_risk" {
		b.WriteString("**Accepted risk.** " + nonEmpty(f.AcceptedRiskRationale, "No rationale was recorded.") + "\n\n")
	}

	if len(f.Evidence) == 0 && len(f.Exchanges) == 0 && len(f.Screenshots) == 0 {
		b.WriteString("_No supporting evidence is attached to this finding._\n\n")
		return
	}
	if len(f.Evidence) > 0 {
		b.WriteString("Evidence:\n\n")
		for _, ev := range f.Evidence {
			fmt.Fprintf(b, "- `%s` — tool run #%d, captured %s", nonEmpty(ev.Tool, "unknown tool"), ev.ToolRunID, ts(ev.CapturedAt))
			if ev.SHA256 != "" {
				fmt.Fprintf(b, ", sha256 `%s`", ev.SHA256)
			}
			b.WriteString("\n")
		}
		b.WriteString("\n")
	}
	if len(f.Exchanges) > 0 {
		b.WriteString("Captured HTTP:\n\n")
		for _, x := range f.Exchanges {
			fmt.Fprintf(b, "- %s — exchange #%d, captured %s, sha256 `%s`\n", exchangeSummary(x), x.ID, ts(x.CapturedAt), x.SHA256)
		}
		b.WriteString("\n")
	}
	if len(f.Screenshots) > 0 {
		b.WriteString("Screenshots (images, which cannot be secret-masked; the files travel in the engagement package):\n\n")
		for _, s := range f.Screenshots {
			fmt.Fprintf(b, "- sha256 `%s`, %d bytes, captured %s\n", s.SHA256, s.Bytes, ts(s.CapturedAt))
		}
		b.WriteString("\n")
	}
}

// exchangeSummary is an exchange's request and outcome in one phrase.
func exchangeSummary(x ExchangeRef) string {
	switch {
	case x.Tunnelled:
		return fmt.Sprintf("`%s`, tunnelled, not intercepted", x.Host)
	case x.Method == "":
		return fmt.Sprintf("`%s`", x.Host)
	case x.Status == nil:
		return fmt.Sprintf("`%s %s%s`, no response", x.Method, x.Host, x.Path)
	}
	return fmt.Sprintf("`%s %s%s` → %d", x.Method, x.Host, x.Path, *x.Status)
}

func writeEvidenceAppendix(b *strings.Builder, rep Report) {
	type row struct {
		ref     EvidenceRef
		finding []int64
	}
	byRun := map[int64]*row{}
	for _, f := range rep.Findings {
		for _, ev := range f.Evidence {
			r, ok := byRun[ev.ToolRunID]
			if !ok {
				r = &row{ref: ev}
				byRun[ev.ToolRunID] = r
			}
			r.finding = append(r.finding, f.ID)
		}
	}

	b.WriteString("## Evidence appendix\n\n")
	if len(byRun) == 0 {
		b.WriteString("No evidence artifacts are attached to this engagement.\n\n")
		return
	}

	ids := make([]int64, 0, len(byRun))
	for id := range byRun {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })

	b.WriteString("| Tool run | Tool | Captured | sha256 | Findings |\n|---|---|---|---|---|\n")
	for _, id := range ids {
		r := byRun[id]
		sort.Slice(r.finding, func(i, j int) bool { return r.finding[i] < r.finding[j] })
		labels := make([]string, len(r.finding))
		for i, fid := range r.finding {
			labels[i] = fmt.Sprintf("#%d", fid)
		}
		fmt.Fprintf(b, "| %d | %s | %s | `%s` | %s |\n",
			id, nonEmpty(r.ref.Tool, "—"), ts(r.ref.CapturedAt),
			nonEmpty(r.ref.SHA256, "—"), strings.Join(labels, ", "))
	}
	b.WriteString("\n")
}

// findingStatus states a finding's status; a fix reads as verified by a
// retest, or as claimed.
func findingStatus(f Finding) string {
	if evidenceGradeKey(f.EvidenceGrade) == findings.GradeNotEstablished {
		switch f.Status {
		case findings.Confirmed:
			return "not established"
		case findings.Open:
			return "open, evidence not established"
		}
	}
	switch {
	case f.InheritedFrom != "":
		return nonEmpty(f.Status, "—") + ", inherited: " + f.InheritedFrom
	case f.Status != findings.Remediated:
		return nonEmpty(f.Status, "—")
	case f.FixVerifiedAt != nil:
		return "remediated, verified by a retest on " + f.FixVerifiedAt.UTC().Format(time.DateOnly)
	default:
		return "remediated, claimed (no retest has verified the fix)"
	}
}

func nonEmpty(s, fallback string) string {
	if strings.TrimSpace(s) == "" {
		return fallback
	}
	return s
}

func retestLabel(outcome string) string {
	switch outcome {
	case pgdb.RetestOutcomeFixed:
		return "FIXED — verified no longer present: the target answered and the check no longer held"
	case pgdb.RetestOutcomeStillVulnerable:
		return "STILL VULNERABLE — the check held again"
	case pgdb.RetestRegressed:
		return "REGRESSED — was recorded as remediated, but is still present"
	case pgdb.RetestOutcomeInconclusive:
		return "INCONCLUSIVE — the check could not show it either way"
	case pgdb.RetestOutcomeRefused:
		return "REFUSED — a gate or the operator stopped the check"
	case pgdb.RetestOutcomeNotRetestable:
		return "NOT RETESTABLE — no recorded check to re-run; retest it manually"
	case retestUnchecked:
		return "NOT CHECKED — the retest run did not reach it"
	case pgdb.RetestNotReobserved:
		return "NOT RE-OBSERVED — not recorded again; nothing re-ran its check, so it is not verified fixed"
	case pgdb.RetestStillOpen:
		return "STILL OPEN — present in both assessments"
	case pgdb.RetestNew:
		return "NEW — not present in the baseline assessment"
	default:
		return outcome
	}
}

func writeRetest(b *strings.Builder, rep Report) {
	rt := rep.Retest
	if rt == nil {
		return
	}
	b.WriteString("## Remediation verification\n\n")
	fmt.Fprintf(b, "This assessment is compared against baseline engagement #%d", rt.BaselineEngagementID)
	if rt.BaselineName != "" {
		fmt.Fprintf(b, " (%s)", rt.BaselineName)
	}
	if rt.BaselineFinishedAt != nil {
		fmt.Fprintf(b, ", completed %s", ts(*rt.BaselineFinishedAt))
	}
	if rt.Run == nil {
		writeFingerprintRetest(b, rt)
		return
	}
	fmt.Fprintf(b, ". Retest run #%d re-ran each baseline finding's recorded confirming check (run %s", rt.Run.ID, rt.Run.Status)
	if rt.Run.FinishedAt != nil {
		fmt.Fprintf(b, " %s", ts(*rt.Run.FinishedAt))
	}
	b.WriteString("). A finding is fixed only when the target answered and its check no longer held.\n\n")

	b.WriteString("| Outcome | Findings |\n|---|---|\n")
	fmt.Fprintf(b, "| Fixed (verified: the target answered, the check no longer held) | %d |\n", rt.Fixed)
	fmt.Fprintf(b, "| Still vulnerable | %d |\n", rt.StillVulnerable)
	fmt.Fprintf(b, "| **Regressed** (recorded as remediated, the check held again) | **%d** |\n", rt.Regressed)
	fmt.Fprintf(b, "| Inconclusive (the target did not answer, or a step failed) | %d |\n", rt.Inconclusive)
	fmt.Fprintf(b, "| Refused (a gate or the operator stopped the check) | %d |\n", rt.Refused)
	fmt.Fprintf(b, "| Not retestable (no recorded check: retest manually) | %d |\n", rt.NotRetestable)
	if rt.Unchecked > 0 {
		fmt.Fprintf(b, "| Not checked (the run did not reach them) | %d |\n", rt.Unchecked)
	}
	fmt.Fprintf(b, "| New since baseline | %d |\n\n", rt.New)

	writeRegressionCallout(b, rt.Regressed)
	if n := rt.Unproven(); n > 0 {
		fmt.Fprintf(b, "> %d finding(s) were shown neither fixed nor still vulnerable. This report is not a clean bill "+
			"of health for them: each is listed below with the reason.\n\n", n)
	}
}

// writeFingerprintRetest states a comparison that re-ran nothing.
func writeFingerprintRetest(b *strings.Builder, rt *RetestSummary) {
	b.WriteString(". Findings are matched by fingerprint, the same identity used for cross-engagement tracking. " +
		"No check was re-run, so a baseline finding that was not recorded again is not re-observed, " +
		"which is not the same as fixed.\n\n")

	b.WriteString("| Outcome | Findings |\n|---|---|\n")
	fmt.Fprintf(b, "| Not re-observed (not verified fixed) | %d |\n", rt.NotReobserved)
	fmt.Fprintf(b, "| Still open | %d |\n", rt.StillOpen)
	fmt.Fprintf(b, "| **Regressed** (recorded as remediated, still present) | **%d** |\n", rt.Regressed)
	fmt.Fprintf(b, "| New since baseline | %d |\n\n", rt.New)

	writeRegressionCallout(b, rt.Regressed)
}

func writeRegressionCallout(b *strings.Builder, regressed int) {
	if regressed > 0 {
		fmt.Fprintf(b, "> %d finding(s) were recorded as remediated but are still present. "+
			"These are listed below with a REGRESSED retest status and warrant attention before "+
			"any further sign-off.\n\n", regressed)
	}
}

func writeAssetContext(b *strings.Builder, rep Report) {
	a := rep.Assets
	if a == nil {
		return
	}
	b.WriteString("## Asset context (operator-declared)\n\n")
	if len(a.Classes) == 0 {
		b.WriteString("No asset classes were declared, so every finding is unclassified and its priority reads the asset as normal.\n\n")
		return
	}
	b.WriteString("What the client's assets are worth, as the operator declared it. A finding's priority takes the most specific " +
		"class its asset matches; the harness never infers one.\n\n")
	b.WriteString("| Criticality | Matches | Data | Availability-sensitive | Declared by | Note |\n|---|---|---|---|---|---|\n")
	for _, c := range a.Classes {
		by := c.DeclaredBy
		if c.Durable {
			by += " (every engagement on the target)"
		}
		avail := "no"
		if c.AvailabilitySensitive {
			avail = "yes"
		}
		fmt.Fprintf(b, "| %s | %s | %s | %s | %s | %s |\n", c.Criticality, codeList(c.Matches),
			nonEmpty(strings.Join(c.DataClasses, ", "), "—"), avail, by, nonEmpty(c.Note, "—"))
	}
	b.WriteString("\n")
}

func writeAuthorization(b *strings.Builder, rep Report) {
	a := rep.Authorization
	b.WriteString("## Authorization\n\n")
	if a == nil {
		b.WriteString(noAuthorization)
		return
	}

	fmt.Fprintf(b, "Testing was carried out under **%s**, authorized by **%s**.\n\n",
		nonEmpty(a.Title, "an untitled authorization"), nonEmpty(a.ClientName, "an unnamed client"))
	b.WriteString("| Field | Value |\n|---|---|\n")
	fmt.Fprintf(b, "| Document sha256 | `%s` |\n", a.DocumentSHA256)
	if a.ValidFrom != nil || a.ValidUntil != nil {
		from, until := "—", "—"
		if a.ValidFrom != nil {
			from = ts(*a.ValidFrom)
		}
		if a.ValidUntil != nil {
			until = ts(*a.ValidUntil)
		}
		fmt.Fprintf(b, "| Valid | %s to %s |\n", from, until)
	}
	if a.AttestedBy != "" {
		at := "—"
		if a.AttestedAt != nil {
			at = ts(*a.AttestedAt)
		}
		fmt.Fprintf(b, "| Attested by | %s on %s |\n", a.AttestedBy, at)
		if a.Assurance == pgdb.AssuranceSigned {
			b.WriteString("| Assurance | signed: operator signature verified at sign-off |\n")
			fmt.Fprintf(b, "| Signing key (sha256) | `%s` |\n", a.KeyID)
		} else {
			b.WriteString("| Assurance | attested: a typed name, not a signature |\n")
		}
	} else {
		b.WriteString("| Attested by | **NOT ATTESTED** |\n")
	}
	b.WriteString("\n")

	if a.ScopeSummary != "" {
		b.WriteString("The authorization records the following scope, in the operator's words:\n\n> " +
			strings.ReplaceAll(a.ScopeSummary, "\n", "\n> ") + "\n\n")
	}
	if a.Scope != nil {
		fmt.Fprintf(b, "The engagement's scope was machine-checked against the authorization's scope (sha256 `%s`): "+
			"%s.\n\n", a.ScopeSHA256, targetList(*a.Scope))
	} else {
		b.WriteString("**Authorization scope not machine-checked.** The authorization records no structured scope, " +
			"so nothing checked the engagement's targets against what the client signed.\n\n")
	}
	b.WriteString("The digest above identifies the document as recorded. Verify it against the signed original.\n\n")
}

// writeRoE names the Rules of Engagement testing ran under; nothing when the
// engagement has none.
func writeRoE(b *strings.Builder, rep Report) {
	r := rep.RoE
	if r == nil {
		return
	}
	b.WriteString("## Rules of Engagement\n\n")
	if r.Current == nil {
		if r.Drafted {
			b.WriteString("**Rules of Engagement were drafted but never signed.**\n\n")
			return
		}
		b.WriteString("**No signed Rules of Engagement are in force.**\n\n")
	} else {
		c := r.Current
		fmt.Fprintf(b, "Testing ran under Rules of Engagement **v%d**, %s **%s** on %s.\n\n",
			c.Version, signoffVerb(*c), nonEmpty(c.SignedBy, "an unnamed operator"), signedAt(c.SignedAt))
		b.WriteString("| Field | Value |\n|---|---|\n")
		fmt.Fprintf(b, "| Content hash (sha256) | `%s` |\n", c.ContentHash)
		if c.Assurance == pgdb.AssuranceSigned {
			b.WriteString("| Assurance | signed: operator signature verified at sign-off |\n")
			fmt.Fprintf(b, "| Signing key (sha256) | `%s` |\n", c.KeyID)
		} else {
			b.WriteString("| Assurance | attested: a typed name, not a signature |\n")
		}
		if c.Attestation != "" {
			fmt.Fprintf(b, "| Attestation | %s |\n", c.Attestation)
		}
		b.WriteString("\n")
	}
	if len(r.ExploitPlan) > 0 {
		b.WriteString("Planned exploits, and the attempts executed against each cap:\n\n")
		b.WriteString("| Exploit | Attempts | Rationale |\n|---|---|---|\n")
		for _, e := range r.ExploitPlan {
			used := fmt.Sprintf("%d (no cap)", e.Used)
			if e.MaxAttempts != nil {
				used = fmt.Sprintf("%d of %d", e.Used, *e.MaxAttempts)
			}
			fmt.Fprintf(b, "| `%s` | %s | %s |\n", e.Technique, used, nonEmpty(e.Rationale, "—"))
		}
		b.WriteString("\n")
	}
	if len(r.Superseded) > 0 {
		b.WriteString("Earlier signed versions, superseded:\n\n")
		for _, v := range r.Superseded {
			fmt.Fprintf(b, "- v%d, `%s`, %s %s on %s\n", v.Version, v.ContentHash, signoffVerb(v), nonEmpty(v.SignedBy, "—"), signedAt(v.SignedAt))
		}
		b.WriteString("\n")
	}
}

func writeAttempts(b *strings.Builder, rep Report) {
	a := rep.Attempts
	if a == nil {
		return
	}
	b.WriteString("## Exploit attempts\n\n")
	if len(a.Items) == 0 {
		b.WriteString("No exploit attempts were made.\n\n")
		return
	}
	fmt.Fprintf(b, "%d attempt(s): %d succeeded, %d only planned. Of those that did not succeed, **%d were stopped by controls** "+
		"(a gate, an operator, the authorization, the exploit plan or the target's defences), **%d were execution noise** "+
		"(the agent's input, the tooling, reachability, or nothing the harness could read), and %d met a target that was not vulnerable.",
		len(a.Items), a.Succeeded, a.Planned, a.BlockedByControls, a.ExecutionNoise, a.NotVulnerable)
	if a.Unattributed > 0 {
		fmt.Fprintf(b, " %d were recorded before causes were, and carry none.", a.Unattributed)
	}
	b.WriteString("\n\n| Attempt | Technique | Target | Outcome | Proof | Cause | Basis |\n|---|---|---|---|---|---|---|\n")
	cell := func(s string) string { return strings.ReplaceAll(nonEmpty(s, "—"), "|", "\\|") }
	for _, x := range a.Items {
		fmt.Fprintf(b, "| #%d | `%s` | %s | %s | %s | %s | %s |\n", x.ID, cell(x.Technique), cell(x.Target), x.Outcome, cell(x.Proof),
			cell(x.Cause), cell(x.Basis))
	}
	b.WriteString("\n")
}

func writeDeviations(b *strings.Builder, rep Report) {
	d := rep.Deviations
	if d == nil {
		return
	}
	b.WriteString("## Deviations\n\n")
	if len(d.Items) == 0 {
		b.WriteString("No off-script action was approved: everything approved was planned for by the Rules of Engagement or standing operator rules.\n\n")
	} else {
		b.WriteString("Actions the operator approved although the signed Rules of Engagement did not anticipate them.\n\n")
		b.WriteString("| Approval | Category | Tool | Arguments | Approved by | When | RoE | Note |\n|---|---|---|---|---|---|---|---|\n")
		for _, x := range d.Items {
			args := "—"
			if len(x.Args) > 0 {
				if raw, err := json.Marshal(x.Args); err == nil {
					args = "`" + strings.ReplaceAll(string(raw), "|", "\\|") + "`"
				}
			}
			by := nonEmpty(x.ApprovedBy, "—")
			if x.Assurance == pgdb.AssuranceSigned {
				by += " (signed)"
			}
			when := "—"
			if x.ApprovedAt != nil {
				when = ts(*x.ApprovedAt)
			}
			roeV := "—"
			if x.RoEVersion > 0 {
				roeV = fmt.Sprintf("v%d", x.RoEVersion)
			}
			fmt.Fprintf(b, "| #%d | %s | %s | %s | %s | %s | %s | %s |\n", x.ApprovalID, x.Category, x.Tool, args, by, when, roeV,
				nonEmpty(x.Note, "—"))
		}
		b.WriteString("\n")
	}
	if f := d.InForce; f != nil {
		if f.Max > 0 {
			fmt.Fprintf(b, "Under Rules of Engagement v%d: %d of %d permitted deviations approved.\n\n", f.RoEVersion, f.Approved, f.Max)
		} else {
			fmt.Fprintf(b, "Under Rules of Engagement v%d: %d deviations approved; the version sets no cap.\n\n", f.RoEVersion, f.Approved)
		}
	}
}

func writeCheckpoints(b *strings.Builder, rep Report) {
	c := rep.Checkpoints
	if c == nil {
		return
	}
	b.WriteString("## Checkpoints\n\n")
	if len(c.Items) == 0 {
		b.WriteString("The agent put no questions to the operator.\n\n")
		return
	}
	b.WriteString("Questions the agent put to the operator mid-engagement, and the answers, as recorded.\n\n")
	b.WriteString("| # | Question | Held | Status | Answer | Answered by | When |\n|---|---|---|---|---|---|---|\n")
	for _, x := range c.Items {
		held := "no"
		if x.Blocking {
			held = "yes"
		}
		answer := x.Answer
		if x.AnswerChoice != "" {
			answer = strings.TrimSpace(x.AnswerChoice + " " + answer)
		}
		by := nonEmpty(x.AnsweredBy, "—")
		if x.SignoffID != nil {
			by += " (signed)"
		}
		when := "—"
		if x.AnsweredAt != nil && x.Status == pgdb.CheckpointAnswered {
			when = ts(*x.AnsweredAt)
		}
		fmt.Fprintf(b, "| #%d | **%s**: %s | %s | %s | %s | %s | %s |\n", x.ID, cell(x.Title), cell(x.Question), held, x.Status,
			nonEmpty(cell(answer), "—"), by, when)
	}
	b.WriteString("\n")
}

// writeAgents breaks the engagement's actions down by client key, so several
// agents acting together are as accountable as one.
func writeAgents(b *strings.Builder, rep Report) {
	agents := rep.Agents
	if agents == nil {
		return
	}
	b.WriteString("## Activity by agent\n\n")
	if len(agents) == 0 {
		b.WriteString("No agent action was recorded in this engagement.\n\n")
		return
	}
	b.WriteString("Each agent acts under its own client key; the model and prompt version are as the operator declared them.\n\n")
	b.WriteString("| Client key | Model / prompt (declared) | Sessions | Tool calls | Refusals | Findings | Attempts | First seen | Last seen |\n" +
		"|---|---|---|---|---|---|---|---|---|\n")
	for _, a := range agents {
		name := cell(nonEmpty(a.KeyName, a.KeyID))
		if a.KeyID == "" {
			name = "*shared admin token or local stdio: not attributable to a client key*"
		}
		declared := "—"
		if a.AgentModel != "" || a.PromptVersion != "" {
			declared = cell(nonEmpty(a.AgentModel, "?") + " / " + nonEmpty(a.PromptVersion, "?"))
		}
		first, last := "—", "—"
		if a.FirstSeen != nil {
			first = ts(*a.FirstSeen)
		}
		if a.LastSeen != nil {
			last = ts(*a.LastSeen)
		}
		fmt.Fprintf(b, "| %s | %s | %d | %d | %d | %d | %d | %s | %s |\n", name, declared, a.Sessions, a.ToolCalls,
			a.Refusals, a.Findings, a.Attempts, first, last)
	}
	b.WriteString("\n")
}

// cell keeps text on one table row.
func cell(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(strings.TrimSpace(s), "|", "\\|"), "\n", " ")
}

// signoffVerb never implies a signature where there is only a typed name.
func signoffVerb(v RoEVersion) string {
	if v.Assurance == pgdb.AssuranceSigned {
		return "signed by"
	}
	return "attested by"
}

func signedAt(t *time.Time) string {
	if t == nil {
		return "—"
	}
	return ts(*t)
}

// targetList states a target scope as a phrase: what it allows, then its
// carve-outs.
func targetList(t sandbox.TargetScope) string {
	out := "it allows " + codeList(slices.Concat(t.CIDRs, t.Hostnames, t.URLGlobs))
	if t.Deny != nil {
		if deny := slices.Concat(t.Deny.CIDRs, t.Deny.Hostnames, t.Deny.URLGlobs); len(deny) > 0 {
			out += " except " + codeList(deny)
		}
	}
	return out
}

func codeList(v []string) string { return "`" + strings.Join(v, "`, `") + "`" }
