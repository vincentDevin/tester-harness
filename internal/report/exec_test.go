package report

import (
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

// execReport is the golden report with what the exec profile reads: a signed
// authorization, a narrative, a fix verified by a retest and one only
// claimed, and an open finding with no stored decision.
func execReport() Report {
	rep := goldenReport()
	attested := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	verified := time.Date(2026, 3, 20, 10, 0, 0, 0, time.UTC)
	rep.Authorization = &AuthorizationSummary{ID: 3, Title: "Q1 external test", ClientName: "Example Corp",
		DocumentSHA256: strings.Repeat("e", 64), AttestedBy: "alice", AttestedAt: &attested,
		Assurance: pgdb.AssuranceSigned, KeyID: strings.Repeat("f", 64)}
	rep.Narrative = Narrative{ExecutiveSummary: "One issue needs action now.", Conclusion: "Fix the upload endpoint first.",
		Edited: true}
	rep.Findings[0].Owner = "Web team"
	rep.Findings = append(rep.Findings,
		Finding{ID: 3, Title: "Default admin password", Severity: "HIGH", Status: "remediated", Asset: "admin.example.com",
			FixVerifiedAt: &verified},
		Finding{ID: 4, Title: "Stack traces in errors", Severity: "LOW", Status: "remediated", Asset: "example.com"},
		Finding{ID: 6, Title: "Verbose server banner", Severity: "INFO", Status: "open", Asset: "example.com"})
	return rep
}

func renderProfile(t *testing.T, rep Report, format, profile string) string {
	t.Helper()
	var b strings.Builder
	if err := NewCoreReporter().Render(t.Context(), &b, rep, format, profile); err != nil {
		t.Fatalf("Render(%s, %s): %v", format, profile, err)
	}
	return b.String()
}

func TestGoldenExecReport(t *testing.T) {
	compareGolden(t, "exec.golden.md", renderProfile(t, execReport(), FormatMarkdown, ProfileExec))
	compareGolden(t, "exec.golden.json", renderProfile(t, execReport(), FormatJSON, ProfileExec))
}

// The exec profile carries no evidence and no tool names in either format,
// and keeps the determinism notice and the narrative's provenance.
func TestExecReportLeavesOutTheWorkingDetail(t *testing.T) {
	for _, format := range []string{FormatMarkdown, FormatJSON} {
		out := renderProfile(t, execReport(), format, ProfileExec)
		for _, absent := range []string{"nuclei", "curl", "tool_run", "upload_exec", "Evidence appendix", "http_exchanges",
			"screenshots", strings.Repeat("a", 64), "CVSS:3.1", "T1190", "WSTG-"} {
			if strings.Contains(out, absent) {
				t.Errorf("%s: the exec report carries %q", format, absent)
			}
		}
		if !strings.Contains(out, "No language model produced") {
			t.Errorf("%s: the exec report lacks the determinism notice", format)
		}
	}
	md := renderProfile(t, execReport(), FormatMarkdown, ProfileExec)
	if !strings.Contains(md, "_Narrative drafted by a language model and reviewed by a human._") {
		t.Error("the exec report hides the narrative's provenance")
	}
}

func TestExecReportStatesWhatIsMissing(t *testing.T) {
	rep := execReport()
	rep.Authorization = nil
	for i := range rep.Findings {
		rep.Findings[i].Status, rep.Findings[i].FixVerifiedAt = "false_positive", nil
	}
	out := renderProfile(t, rep, FormatMarkdown, ProfileExec)
	for _, want := range []string{noAuthorization, "No finding needs action now.", "No fix has been verified by a retest.",
		"Nothing else is open.", "| ACT | 0 |"} {
		if !strings.Contains(out, want) {
			t.Errorf("exec report lacks %q:\n%s", want, out)
		}
	}

	attested := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		a    AuthorizationSummary
		want string
	}{
		{AuthorizationSummary{Title: "T", ClientName: "C"}, "authorized by **C**, but **nobody has attested it**."},
		{AuthorizationSummary{AttestedBy: "bob", AttestedAt: &attested, Assurance: pgdb.AssuranceAttested},
			"attested by bob on 2026-03-01 (a typed name, not a signature)."},
		{AuthorizationSummary{Assurance: pgdb.AssuranceSigned}, "signed by an unnamed operator on — (operator signature verified)."},
	} {
		rep.Authorization = &c.a
		if out := renderProfile(t, rep, FormatMarkdown, ProfileExec); !strings.Contains(out, c.want) {
			t.Errorf("authorization %+v: exec report lacks %q", c.a, c.want)
		}
	}
}
