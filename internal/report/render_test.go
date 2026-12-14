package report

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"slices"
	"strings"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/findings"
	"testing"
	"time"
)

// updateGolden regenerates the committed report fixtures. Deliberately a flag
// rather than an env var so regenerating is an explicit act.
var updateGolden = flag.Bool("update", false, "regenerate the golden report fixtures")

// goldenReport is a fixed, fully-populated report. It stands in for the
// scripted golden engagement (H4) until that harness exists, and it is what the
// determinism assertions render.
func goldenReport() Report {
	finished := time.Date(2026, 3, 14, 18, 30, 0, 0, time.UTC)
	due := time.Date(2026, 4, 1, 0, 0, 0, 0, time.UTC)
	created := 201
	return Report{
		Engagement: EngagementSummary{
			ID: 42, Name: "Q1 external assessment", Target: "example.com",
			TargetID: "11111111-1111-1111-1111-111111111111", Role: "web-pentest",
			Status:    "complete",
			StartedAt: time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC), FinishedAt: &finished,
		},
		Scope: ScopeSummary{
			Hostnames:  []string{"api.example.com", "example.com"},
			CIDRs:      []string{"10.0.0.0/24"},
			OutOfScope: []string{"WSTG-BUSL-09 — Excluded by the rules of engagement."},
			NotRun: map[string]string{
				"WSTG-CRYP-04": "Target refused connections during the window.",
				"WSTG-ATHN-07": "Credentials were not provisioned in time.",
			},
		},
		Findings: []Finding{
			{
				ID: 2, Title: "Unauthenticated RCE", Severity: "CRITICAL", Status: "confirmed", EvidenceGrade: findings.GradeVerified,
				Asset: "api.example.com", CVSSScore: 9.8,
				Priority:          "act",
				PriorityRationale: "act (policy default@2): exploitation proven, automatable yes, impact total, asset unknown (read as normal)",
				CVSSVector:        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
				ATTCKTechniqueID:  "T1190",
				Description:       "The upload endpoint executes uploaded files.",
				Remediation:       "Patch to 2.4.1 and restrict the management port.",
				DueDate:           &due,
				Evidence: []EvidenceRef{
					{ToolRunID: 7, Tool: "nuclei", SHA256: strings.Repeat("a", 64),
						CapturedAt: time.Date(2026, 3, 14, 11, 0, 0, 0, time.UTC)},
					{ToolRunID: 9, Tool: "curl", SHA256: strings.Repeat("b", 64),
						CapturedAt: time.Date(2026, 3, 14, 11, 5, 0, 0, time.UTC)},
				},
				Exchanges: []ExchangeRef{
					{ID: 31, Method: "POST", Host: "api.example.com", Path: "/upload", Status: &created,
						CapturedAt: time.Date(2026, 3, 14, 11, 4, 0, 0, time.UTC), SHA256: strings.Repeat("c", 64)},
				},
				Screenshots: []ScreenshotRef{
					{SHA256: strings.Repeat("d", 64), Bytes: 48213, CapturedAt: time.Date(2026, 3, 14, 11, 6, 0, 0, time.UTC)},
				},
			},
			{ID: 8, Title: "Directory listing", Severity: "LOW", Status: "open", EvidenceGrade: findings.GradeReported, Asset: "example.com", Priority: "track",
				PriorityRationale: "track (policy default@2): exploitation none, automatable no, impact partial, asset unknown (read as normal)"},
			{
				ID: 5, Title: "Legacy TLS accepted", Severity: "MEDIUM", Status: "accepted_risk", EvidenceGrade: findings.GradeCorrelated,
				Asset: "example.com", AcceptedRiskRationale: "mTLS at the edge; retired next quarter.",
				Evidence: []EvidenceRef{
					{ToolRunID: 7, Tool: "nuclei", SHA256: strings.Repeat("a", 64),
						CapturedAt: time.Date(2026, 3, 14, 11, 0, 0, 0, time.UTC)},
				},
			},
		},
		Attempts: &AttemptsSummary{
			Items: []AttemptLine{
				{ID: 11, Technique: "exploit/multi/http/upload_exec", Target: "api.example.com", Outcome: "refused",
					Cause: "policy", Basis: "gate:out_of_scope", At: time.Date(2026, 3, 14, 10, 0, 0, 0, time.UTC)},
				{ID: 12, Technique: "exploit/multi/http/upload_exec", Target: "api.example.com", Outcome: "inconclusive",
					Cause: "target_unreachable", Basis: "signature:refused", At: time.Date(2026, 3, 14, 10, 30, 0, 0, time.UTC)},
				{ID: 13, Technique: "exploit/multi/http/upload_exec", Target: "api.example.com", Outcome: "succeeded",
					Proof: "strong", At: time.Date(2026, 3, 14, 11, 2, 0, 0, time.UTC)},
			},
			Succeeded: 1, BlockedByControls: 1, ExecutionNoise: 1,
		},
		GeneratedAt: time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC),
	}
}

func render(t *testing.T, rep Report, format string) string {
	t.Helper()
	var buf bytes.Buffer
	if err := NewCoreReporter().Render(context.Background(), &buf, rep, format, ProfileTechnical); err != nil {
		t.Fatalf("Render(%s): %v", format, err)
	}
	return buf.String()
}

// THE acceptance criterion: the same report renders byte-identical twice. A
// report that can silently differ between two runs cannot support a claim of
// reproducibility.
//
// Rendered many times rather than twice, because the classic source of drift
// here is Go's randomized map iteration — one extra pass makes an intermittent
// failure near-certain instead of a coin flip.
func TestRenderIsByteIdenticalAcrossRuns(t *testing.T) {
	for _, format := range []string{FormatMarkdown, FormatJSON} {
		first := render(t, goldenReport(), format)
		for i := 0; i < 20; i++ {
			if got := render(t, goldenReport(), format); got != first {
				t.Fatalf("%s render #%d differs from the first — the report is not deterministic", format, i+2)
			}
		}
		if len(first) == 0 {
			t.Fatalf("%s rendered nothing", format)
		}
	}
}

// Map-backed sections are the specific determinism risk, so pin their order
// explicitly rather than trusting the loop above to have caught it.
func TestNotRunSectionIsOrdered(t *testing.T) {
	out := render(t, goldenReport(), FormatMarkdown)
	athn := strings.Index(out, "WSTG-ATHN-07")
	cryp := strings.Index(out, "WSTG-CRYP-04")
	if athn < 0 || cryp < 0 {
		t.Fatalf("not-run entries missing from the report")
	}
	if athn > cryp {
		t.Error("not-run entries are not sorted; map iteration order leaked into the report")
	}
}

// Every rendered report must carry the provenance statement — the claim is only
// worth something to the person holding the document.
func TestDeterminismNoticeIsInTheOutput(t *testing.T) {
	md := render(t, goldenReport(), FormatMarkdown)
	if !strings.Contains(md, "No language model produced, altered, or re-ranked it") {
		t.Error("markdown report omits the determinism notice")
	}
	js := render(t, goldenReport(), FormatJSON)
	if !strings.Contains(js, "determinism_notice") {
		t.Error("json report omits the determinism notice")
	}
}

// Narrative is the only model-authored content, and it must always be labelled
// — including when it is absent, so a reader is never left guessing whether a
// blank section means "nothing to say" or "not written".
func TestNarrativeProvenanceIsAlwaysDisclosed(t *testing.T) {
	blank := render(t, goldenReport(), FormatMarkdown)
	if !strings.Contains(blank, "No narrative has been drafted") {
		t.Error("an absent narrative is not disclosed")
	}

	rep := goldenReport()
	rep.Narrative = Narrative{ExecutiveSummary: "Two exploitable issues were confirmed.", Model: "claude-opus-5"}
	drafted := render(t, rep, FormatMarkdown)
	if !strings.Contains(drafted, "Two exploitable issues were confirmed.") {
		t.Error("narrative prose was dropped")
	}
	if !strings.Contains(drafted, "NOT yet reviewed by a human") {
		t.Error("unreviewed model prose is not flagged as unreviewed")
	}

	rep.Narrative.Edited = true
	reviewed := render(t, rep, FormatMarkdown)
	if !strings.Contains(reviewed, "reviewed by a human") || strings.Contains(reviewed, "NOT yet reviewed") {
		t.Error("human-reviewed prose is still flagged as unreviewed")
	}
}

// A conclusion closes the report, after the evidence appendix, with its
// provenance; without one there is no Conclusion heading at all.
func TestConclusionClosesTheReport(t *testing.T) {
	if out := render(t, goldenReport(), FormatMarkdown); strings.Contains(out, "## Conclusion") {
		t.Error("a report with no conclusion rendered a Conclusion heading")
	}

	rep := goldenReport()
	rep.Narrative = Narrative{Conclusion: "Fix the injection first.", Model: "claude-opus-5"}
	out := render(t, rep, FormatMarkdown)
	_, tail, ok := strings.Cut(out, "## Evidence appendix")
	if !ok {
		t.Fatal("no evidence appendix")
	}
	want := "## Conclusion\n\nFix the injection first.\n\n_Narrative drafted by claude-opus-5 and NOT yet reviewed by a human._\n\n"
	if !strings.HasSuffix(tail, want) {
		t.Errorf("the report does not end with the conclusion and its provenance:\n%s", tail)
	}
}

// Findings are ordered by their stored priority decision, those with none
// last, then worst severity first, then by id: a total order, so two builds
// cannot disagree and a reader sees what needs action first.
func TestSortFindingsByPriority(t *testing.T) {
	in := []Finding{
		{ID: 5, Severity: "MEDIUM"},
		{ID: 8, Severity: "LOW", Priority: "track"},
		{ID: 2, Severity: "CRITICAL", Priority: "act"},
		{ID: 9, Severity: "LOW", Priority: "attend"},
		{ID: 1, Severity: "CRITICAL", Priority: "urgent"},
		{ID: 3, Severity: "LOW", Priority: "track"},
		{ID: 4, Severity: "HIGH", Priority: "track"},
	}
	sortFindings(in)
	got := make([]int64, len(in))
	for i, f := range in {
		got[i] = f.ID
	}
	if want := []int64{2, 9, 4, 3, 8, 1, 5}; !slices.Equal(got, want) {
		t.Errorf("order = %v, want %v (an unknown decision ranks with none)", got, want)
	}
}

// Only the event that set the current status says whether it was inherited.
func TestInheritedFrom(t *testing.T) {
	inherited := pgdb.FindingEvent{Kind: pgdb.FindingEventInherited, ToStatus: "false_positive", Note: "carried over"}
	reassigned := pgdb.FindingEvent{Kind: pgdb.FindingEventOwnerChanged, ToStatus: "false_positive"}
	reopened := pgdb.FindingEvent{Kind: pgdb.FindingEventStatusChanged, ToStatus: "open"}
	dismissed := pgdb.FindingEvent{Kind: pgdb.FindingEventStatusChanged, ToStatus: "false_positive"}
	for _, c := range []struct {
		events []pgdb.FindingEvent
		want   string
	}{
		{[]pgdb.FindingEvent{inherited, reassigned}, "carried over"},
		{[]pgdb.FindingEvent{inherited, reopened, dismissed}, ""},
		{nil, ""},
	} {
		if got := inheritedFrom(c.events, "false_positive"); got != c.want {
			t.Errorf("inheritedFrom(%+v) = %q, want %q", c.events, got, c.want)
		}
	}
}

// An accepted risk must never render as a bare status: the rationale is the
// first thing an auditor asks for.
func TestAcceptedRiskAlwaysShowsItsRationale(t *testing.T) {
	out := render(t, goldenReport(), FormatMarkdown)
	if !strings.Contains(out, "mTLS at the edge") {
		t.Error("accepted-risk rationale is missing")
	}

	rep := goldenReport()
	for i := range rep.Findings {
		if rep.Findings[i].Status == "accepted_risk" {
			rep.Findings[i].AcceptedRiskRationale = ""
		}
	}
	bare := render(t, rep, FormatMarkdown)
	if !strings.Contains(bare, "No rationale was recorded.") {
		t.Error("an accepted risk with no rationale renders silently, hiding the gap")
	}
}

// A fix reads as verified only when a retest showed it; otherwise it was
// claimed. Who fixes a finding is shown when someone was named.
func TestFixesReadAsClaimedOrVerified(t *testing.T) {
	rep := goldenReport()
	verified := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)
	rep.Findings[0].Status, rep.Findings[0].Owner = "remediated", "Web team"
	rep.Findings[1].Status, rep.Findings[1].FixVerifiedAt = "remediated", &verified
	out := render(t, rep, FormatMarkdown)
	for _, want := range []string{
		"| Status | remediated, claimed (no retest has verified the fix) |",
		"| Status | remediated, verified by a retest on 2026-03-14 |",
		"| Owner | Web team |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report does not state %q", want)
		}
	}
}

// Several agents in one engagement are broken down by client key, the
// unattributable share is named as such, and each finding names its recorder.
func TestActivityByAgent(t *testing.T) {
	rep := goldenReport()
	first := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)
	rep.Agents = []pgdb.AgentActivity{
		{KeyID: "ka", KeyName: "agent-a", AgentModel: "model-x", PromptVersion: "v3", Sessions: 1, ToolCalls: 12, Findings: 2, FirstSeen: &first, LastSeen: &first},
		{KeyID: "", ToolCalls: 1},
	}
	rep.Findings[0].RecordedBy = "agent-a"
	out := render(t, rep, FormatMarkdown)
	for _, want := range []string{
		"## Activity by agent",
		"| agent-a | model-x / v3 | 1 | 12 | 0 | 2 | 0 |",
		"not attributable to a client key",
		"| Recorded by | agent-a |",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("report does not contain %q", want)
		}
	}
	rep.Agents = []pgdb.AgentActivity{}
	if out := render(t, rep, FormatMarkdown); !strings.Contains(out, "No agent action was recorded") {
		t.Error("an engagement with no agent action is not stated as such")
	}
}

// Absences are stated, not implied. An empty section could otherwise read as a
// rendering failure rather than a result.
func TestEmptyStatesAreExplicit(t *testing.T) {
	empty := Report{
		Engagement:  EngagementSummary{ID: 1, Name: "empty", Target: "nothing.example.com"},
		GeneratedAt: time.Date(2026, 3, 15, 12, 0, 0, 0, time.UTC),
	}
	out := render(t, empty, FormatMarkdown)
	for _, want := range []string{
		"No findings were recorded",
		"No scope restrictions were recorded",
		"No exclusions were recorded",
		"every in-scope test recorded as planned was executed",
		"No evidence artifacts are attached",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("empty report does not state %q", want)
		}
	}
}

// A finding with no evidence must say so rather than looking as well-supported
// as one with a full chain.
func TestFindingWithoutEvidenceSaysSo(t *testing.T) {
	out := render(t, goldenReport(), FormatMarkdown)
	if !strings.Contains(out, "No supporting evidence is attached to this finding.") {
		t.Error("an unevidenced finding is not flagged")
	}
}

// The appendix lists each artifact once, with every finding that cites it.
func TestEvidenceAppendixDeduplicatesArtifacts(t *testing.T) {
	out := render(t, goldenReport(), FormatMarkdown)
	_, appendix, ok := strings.Cut(out, "## Evidence appendix")
	if !ok {
		t.Fatal("the report has no evidence appendix")
	}
	if n := strings.Count(appendix, "| 7 | nuclei |"); n != 1 {
		t.Errorf("tool run 7 appears %d times in the appendix, want 1", n)
	}
	if !strings.Contains(appendix, "#2, #5") {
		t.Error("the shared artifact does not list both findings that cite it")
	}
}

func TestUnsupportedFormatIsRejected(t *testing.T) {
	var buf bytes.Buffer
	err := NewCoreReporter().Render(context.Background(), &buf, goldenReport(), "pdf", ProfileTechnical)
	if err == nil {
		t.Fatal("Render accepted an unsupported format")
	}
	if !errors.Is(err, ErrUnsupportedFormat) || !strings.Contains(err.Error(), `"pdf"`) {
		t.Errorf("error = %v, want ErrUnsupportedFormat naming the format", err)
	}
}

// ForProfile is the report a profile's JSON carries; Profiles names them all.
func TestForProfile(t *testing.T) {
	if got, want := NewCoreReporter().Profiles(), []string{ProfileBounty, ProfileDetection, ProfileDisclosure, ProfileExec, ProfileTechnical, ProfileTicket}; !slices.Equal(got, want) {
		t.Errorf("Profiles() = %v, want %v", got, want)
	}
	whole, err := ForProfile(goldenReport(), "")
	if err != nil || whole.Attempts == nil || len(whole.Findings[0].Evidence) == 0 {
		t.Errorf("technical = (%+v, %v), want the whole report", whole.Attempts, err)
	}
	exec, err := ForProfile(goldenReport(), ProfileExec)
	if err != nil || exec.Attempts != nil || exec.Findings[0].Evidence != nil || exec.Findings[0].Title == "" {
		t.Errorf("exec = (%+v, %v), want the findings without their evidence", exec.Findings[0], err)
	}
	if _, err := ForProfile(goldenReport(), "board"); !errors.Is(err, ErrUnknownProfile) {
		t.Errorf("unknown profile: err = %v, want ErrUnknownProfile", err)
	}
}

func TestProfileByName(t *testing.T) {
	technical := render(t, goldenReport(), FormatMarkdown)
	for _, name := range []string{"", " Technical "} {
		var buf bytes.Buffer
		if err := NewCoreReporter().Render(context.Background(), &buf, goldenReport(), FormatMarkdown, name); err != nil {
			t.Fatalf("Render(profile %q): %v", name, err)
		}
		if buf.String() != technical {
			t.Errorf("profile %q did not render the technical report", name)
		}
	}

	for _, format := range []string{FormatMarkdown, FormatJSON} {
		var buf bytes.Buffer
		err := NewCoreReporter().Render(context.Background(), &buf, goldenReport(), format, "board")
		if !errors.Is(err, ErrUnknownProfile) || !strings.Contains(err.Error(), `"board"`) ||
			!strings.Contains(err.Error(), ProfileTechnical) {
			t.Errorf("%s: error = %v, want ErrUnknownProfile naming it and the profiles there are", format, err)
		}
		if buf.Len() != 0 {
			t.Errorf("%s: an unknown profile wrote %d bytes", format, buf.Len())
		}
	}
}

func TestFormatsAdvertised(t *testing.T) {
	got := NewCoreReporter().Formats()
	if len(got) != 2 || got[0] != FormatMarkdown || got[1] != FormatJSON {
		t.Fatalf("Formats() = %v, want [markdown json]", got)
	}
}

// TestGoldenMarkdownReport pins the rendered output byte-for-byte against a
// committed file.
//
// The determinism test above proves a render is stable within one binary; this
// one proves it is stable across CHANGES. Any edit to the renderer shows up as
// a reviewable diff in testdata rather than silently altering what customers
// receive. Regenerate deliberately with -update when a change is intended.
func TestGoldenMarkdownReport(t *testing.T) {
	got := render(t, goldenReport(), FormatMarkdown)
	compareGolden(t, "report.golden.md", got)
}

func TestGoldenJSONReport(t *testing.T) {
	got := render(t, goldenReport(), FormatJSON)
	compareGolden(t, "report.golden.json", got)
}

func compareGolden(t *testing.T, name, got string) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *updateGolden {
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatalf("update golden: %v", err)
		}
		t.Logf("updated %s", path)
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s: %v (run: go test ./internal/report -update)", path, err)
	}
	if got != string(want) {
		t.Errorf("rendered report differs from %s.\n"+
			"If the change is intended, regenerate with: go test ./internal/report -update\n"+
			"--- got (first 600 bytes) ---\n%s", path, firstN(got, 600))
	}
}

func firstN(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "\n…"
}

// retestReport is the golden report with a remediation-verification section.
func retestReport() Report {
	rep := goldenReport()
	baselineFinished := time.Date(2026, 1, 10, 17, 0, 0, 0, time.UTC)
	rep.Retest = &RetestSummary{
		BaselineEngagementID: 17,
		BaselineName:         "Q4 external assessment",
		BaselineFinishedAt:   &baselineFinished,
		NotReobserved:        2,
		StillOpen:            1,
		Regressed:            1,
		New:                  1,
	}
	rep.Findings[0].RetestStatus = "regressed"
	rep.Findings[1].RetestStatus = "still_open"
	rep.Findings[2].RetestStatus = "new"
	return rep
}

// retestRunReport is the golden report as a retest run stated it.
func retestRunReport() Report {
	rep := retestReport()
	finished := time.Date(2026, 3, 14, 18, 0, 0, 0, time.UTC)
	rt := rep.Retest
	rt.Run = &RetestRun{ID: 4, Status: "finished", FinishedAt: &finished}
	rt.NotReobserved, rt.StillOpen = 0, 0
	rt.Fixed, rt.Regressed, rt.Inconclusive, rt.Refused, rt.NotRetestable, rt.New = 1, 1, 1, 0, 0, 0
	rep.Findings[0].RetestStatus, rep.Findings[0].RetestDetail = "regressed", "the fix no longer holds: output contains \"uid=0(root)\""
	rep.Findings[0].RetestExecutions = []string{"exec-31", "exec-32"}
	rep.Findings[1].RetestStatus, rep.Findings[1].RetestDetail = "fixed", "the target answered and the predicate no longer holds"
	rep.Findings[2].RetestStatus, rep.Findings[2].RetestDetail = "inconclusive", "the target did not answer, so the check proves nothing"
	return rep
}

// A retest is still a report, so it renders through the same Reporter — and it
// must be just as reproducible.
func TestRetestRendersDeterministically(t *testing.T) {
	for _, format := range []string{FormatMarkdown, FormatJSON} {
		first := render(t, retestReport(), format)
		for i := 0; i < 10; i++ {
			if got := render(t, retestReport(), format); got != first {
				t.Fatalf("%s retest render #%d differs", format, i+2)
			}
		}
	}
}

// "Regressed" is the finding a client most needs to see: it was signed off as
// fixed and is still there. It must never read like an ordinary open issue.
func TestRegressedFindingsAreCalledOut(t *testing.T) {
	out := render(t, retestReport(), FormatMarkdown)

	if !strings.Contains(out, "# Remediation verification") {
		t.Error("a retest report is titled as a first-pass assessment")
	}
	if !strings.Contains(out, "REGRESSED — was recorded as remediated, but is still present") {
		t.Error("the regressed finding is not explained in words")
	}
	if !strings.Contains(out, "warrant attention before any further sign-off") {
		t.Error("a regression does not raise a callout")
	}
	if !strings.Contains(out, "baseline engagement #17") {
		t.Error("the baseline engagement is not identified")
	}
	// Every bucket present, including zeros, so the table shape is stable.
	for _, row := range []string{"Not re-observed (not verified fixed)", "Still open", "New since baseline"} {
		if !strings.Contains(out, row) {
			t.Errorf("retest table is missing the %q row", row)
		}
	}
}

// No regressions is a result worth stating, not a row to omit — and the
// callout must not fire.
func TestCleanRetestDoesNotWarn(t *testing.T) {
	rep := retestReport()
	rep.Retest.Regressed = 0
	for i := range rep.Findings {
		if rep.Findings[i].RetestStatus == "regressed" {
			rep.Findings[i].RetestStatus = "still_open"
		}
	}
	out := render(t, rep, FormatMarkdown)
	if strings.Contains(out, "warrant attention before any further sign-off") {
		t.Error("a clean retest still raises the regression callout")
	}
	if !strings.Contains(out, "| **Regressed** (recorded as remediated, still present) | **0** |") {
		t.Error("zero regressions is omitted rather than stated")
	}
}

// A first-pass report must not sprout a retest section.
func TestNonRetestReportHasNoRetestSection(t *testing.T) {
	out := render(t, goldenReport(), FormatMarkdown)
	if strings.Contains(out, "## Remediation verification") {
		t.Error("a first-pass report rendered a retest section")
	}
	if !strings.Contains(out, "# Security assessment") {
		t.Error("a first-pass report is not titled as an assessment")
	}
	if strings.Contains(out, "| Retest |") {
		t.Error("a first-pass report shows retest status on findings")
	}
}

func TestGoldenRetestReport(t *testing.T) {
	compareGolden(t, "retest.golden.md", render(t, retestReport(), FormatMarkdown))
}

func TestGoldenRetestRunReport(t *testing.T) {
	compareGolden(t, "retest-run.golden.md", render(t, retestRunReport(), FormatMarkdown))
}

// Only a retest run can call a finding fixed; a fingerprint comparison never
// does, and a run that left findings unproven says so.
func TestRetestWordingIsEarned(t *testing.T) {
	compared := render(t, retestReport(), FormatMarkdown)
	if strings.Contains(compared, "FIXED") || strings.Contains(compared, "verified no longer present") {
		t.Error("a fingerprint comparison calls a finding fixed")
	}
	if !strings.Contains(compared, "No check was re-run") {
		t.Error("a fingerprint comparison does not say nothing was re-run")
	}
	run := render(t, retestRunReport(), FormatMarkdown)
	for _, want := range []string{"Retest run #4 re-ran", "FIXED — verified no longer present", "| Retest ran | `exec-31`, `exec-32` |",
		"1 finding(s) were shown neither fixed nor still vulnerable", "INCONCLUSIVE"} {
		if !strings.Contains(run, want) {
			t.Errorf("the run's report lacks %q", want)
		}
	}
	if strings.Contains(run, "Not checked") {
		t.Error("a run that reached every finding lists a not-checked row")
	}
	clean := retestRunReport()
	clean.Retest.Inconclusive, clean.Retest.Regressed = 0, 0
	if out := render(t, clean, FormatMarkdown); strings.Contains(out, "not a clean bill") || strings.Contains(out, "warrant attention") {
		t.Error("a clean run still warns")
	}
}

// An engagement with no recorded authorization must SAY so. Omitting the
// section would read as an oversight in the report; stating it reads as a fact
// about the engagement, which is what it is.
func TestMissingAuthorizationIsStatedNotOmitted(t *testing.T) {
	out := render(t, goldenReport(), FormatMarkdown)
	if !strings.Contains(out, "## Authorization") {
		t.Fatal("the authorization section is omitted entirely")
	}
	if !strings.Contains(out, "No signed client authorization is recorded") {
		t.Error("a missing authorization is not stated")
	}
	if !strings.Contains(out, "should not be treated as evidence of authorized testing") {
		t.Error("the report does not warn about what an unauthorized record means")
	}
}

func TestAuthorizationIsReported(t *testing.T) {
	rep := goldenReport()
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC)
	attested := time.Date(2026, 2, 28, 9, 0, 0, 0, time.UTC)
	rep.Authorization = &AuthorizationSummary{
		ID: 3, Title: "Q1 penetration test authorization", ClientName: "Example Corp",
		DocumentSHA256: strings.Repeat("d", 64),
		ValidFrom:      &from, ValidUntil: &until,
		ScopeSummary: "External perimeter only. No social engineering.",
		AttestedBy:   "alice", AttestedAt: &attested,
	}
	out := render(t, rep, FormatMarkdown)

	for _, want := range []string{
		"Q1 penetration test authorization",
		"Example Corp",
		strings.Repeat("d", 64),
		"Attested by | alice",
		"External perimeter only",
		"Verify it against the signed original",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("authorization section is missing %q", want)
		}
	}
	if strings.Contains(out, "No signed client authorization is recorded") {
		t.Error("an authorized engagement still claims to have no authorization")
	}
}

// An authorization that somehow reaches a report unattested must not imply
// somebody signed off.
func TestUnattestedAuthorizationIsFlagged(t *testing.T) {
	rep := goldenReport()
	rep.Authorization = &AuthorizationSummary{
		ID: 4, Title: "Draft", ClientName: "Example Corp", DocumentSHA256: strings.Repeat("e", 64),
	}
	out := render(t, rep, FormatMarkdown)
	if !strings.Contains(out, "NOT ATTESTED") {
		t.Error("an unattested authorization is not flagged in the report")
	}
}

func TestGoldenAuthorizedReport(t *testing.T) {
	rep := goldenReport()
	from := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	until := time.Date(2026, 3, 31, 0, 0, 0, 0, time.UTC)
	attested := time.Date(2026, 2, 28, 9, 0, 0, 0, time.UTC)
	rep.Authorization = &AuthorizationSummary{
		ID: 3, Title: "Q1 penetration test authorization", ClientName: "Example Corp",
		DocumentSHA256: strings.Repeat("d", 64),
		ValidFrom:      &from, ValidUntil: &until,
		ScopeSummary: "External perimeter only. No social engineering.",
		AttestedBy:   "alice", AttestedAt: &attested,
	}
	compareGolden(t, "authorized.golden.md", render(t, rep, FormatMarkdown))
}

// Each kind of captured exchange reads as one phrase.
func TestExchangeSummary(t *testing.T) {
	ok := 200
	for want, x := range map[string]ExchangeRef{
		"`GET a.example.com/x` → 200":                 {Method: "GET", Host: "a.example.com", Path: "/x", Status: &ok},
		"`POST a.example.com/y`, no response":         {Method: "POST", Host: "a.example.com", Path: "/y"},
		"`a.example.com`, tunnelled, not intercepted": {Host: "a.example.com", Tunnelled: true},
		"`a.example.com`":                             {Host: "a.example.com"},
	} {
		if got := exchangeSummary(x); got != want {
			t.Errorf("summary = %q, want %q", got, want)
		}
	}
}

// The attempts section separates what controls stopped from execution noise,
// and says when causes are missing or there was nothing to attempt.
func TestAttemptsSection(t *testing.T) {
	out := render(t, goldenReport(), FormatMarkdown)
	_, section, ok := strings.Cut(out, "## Exploit attempts")
	if !ok {
		t.Fatal("the report has no exploit attempts section")
	}
	for _, want := range []string{"**1 were stopped by controls**", "**1 were execution noise**", "| #11 | `exploit/multi/http/upload_exec` | api.example.com | refused | — | policy | gate:out_of_scope |",
		"| #13 | `exploit/multi/http/upload_exec` | api.example.com | succeeded | strong | — | — |", "| #13 |", "| — | — |"} {
		if !strings.Contains(section, want) {
			t.Errorf("attempts section lacks %q:\n%s", want, section)
		}
	}
	rep := goldenReport()
	rep.Attempts = &AttemptsSummary{Items: []AttemptLine{{ID: 1, Outcome: "failed", Target: "a|b"}}, Unattributed: 1}
	if out := render(t, rep, FormatMarkdown); !strings.Contains(out, "1 were recorded before causes were") || !strings.Contains(out, `a\|b`) {
		t.Errorf("an unattributed attempt:\n%s", out)
	}
	rep.Attempts = &AttemptsSummary{}
	if out := render(t, rep, FormatMarkdown); !strings.Contains(out, "No exploit attempts were made.") {
		t.Error("no attempts must say so")
	}
	rep.Attempts = nil
	if out := render(t, rep, FormatMarkdown); strings.Contains(out, "## Exploit attempts") {
		t.Error("a report built without attempts has no section")
	}
}

// Every outcome is said in words, and only a run's fixed says "verified".
func TestRetestLabels(t *testing.T) {
	for outcome, want := range map[string]string{
		"fixed":            "FIXED — verified no longer present",
		"still_vulnerable": "STILL VULNERABLE",
		"regressed":        "REGRESSED",
		"inconclusive":     "INCONCLUSIVE",
		"refused":          "REFUSED",
		"not_retestable":   "NOT RETESTABLE — no recorded check to re-run; retest it manually",
		"unchecked":        "NOT CHECKED",
		"not_reobserved":   "NOT RE-OBSERVED — not recorded again; nothing re-ran its check, so it is not verified fixed",
		"still_open":       "STILL OPEN",
		"new":              "NEW",
		"something_else":   "something_else",
	} {
		got := retestLabel(outcome)
		if !strings.HasPrefix(got, want) {
			t.Errorf("retestLabel(%q) = %q, want it to start %q", outcome, got, want)
		}
		if outcome != "fixed" && strings.Contains(got, "verified no longer present") {
			t.Errorf("retestLabel(%q) claims a verified fix", outcome)
		}
	}
}

// A signed authorization names its key; a dismissal carried over from an
// earlier engagement says so beside its status.
func TestTechnicalReportStatesAssuranceAndInheritance(t *testing.T) {
	rep := goldenReport()
	at := time.Date(2026, 3, 1, 9, 0, 0, 0, time.UTC)
	rep.Authorization = &AuthorizationSummary{Title: "T", ClientName: "C", DocumentSHA256: "abc", AttestedBy: "alice",
		AttestedAt: &at, Assurance: pgdb.AssuranceSigned, KeyID: "k1"}
	for i := range rep.Findings {
		if rep.Findings[i].Status == "accepted_risk" {
			rep.Findings[i].InheritedFrom = "carried over from finding #3 of engagement #7"
		}
	}
	out := render(t, rep, FormatMarkdown)
	for _, want := range []string{"| Assurance | signed: operator signature verified at sign-off |", "| Signing key (sha256) | `k1` |",
		"| Status | accepted_risk, inherited: carried over from finding #3 of engagement #7 |"} {
		if !strings.Contains(out, want) {
			t.Errorf("technical report lacks %q", want)
		}
	}
}

func TestNotEstablishedFindingNeverRendersAsConfirmed(t *testing.T) {
	rep := goldenReport()
	rep.Findings[0].EvidenceGrade = findings.GradeNotEstablished
	rep.Findings[0].Status = findings.Confirmed
	out := render(t, rep, FormatMarkdown)
	if strings.Contains(out, "| Status | confirmed |") {
		t.Error("a not-established finding rendered as confirmed")
	}
	for _, want := range []string{"| Status | not established |", "| Evidence grade | Not established |"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered report lacks %q", want)
		}
	}
	// The grade table leads with every grade and counts it.
	if !strings.Contains(out, "| Verified | 0 |") || !strings.Contains(out, "| Not established | 1 |") {
		t.Errorf("evidence-grade table missing/miscount:\n%s", out)
	}
}
