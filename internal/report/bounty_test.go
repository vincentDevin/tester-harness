package report

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"tester-harness/internal/bounty"
	pgdb "tester-harness/internal/database/postgres"
)

// bountyReport is the golden report built for finding #2's submission: in
// the program's scope under a wildcard, rated in its rubric, reproduced by a
// tool run and a captured exchange.
func bountyReport() Report {
	rep := goldenReport()
	rep.Findings[0].Asset = "upload.example.com"
	rep.Findings[0].Proof = "The response to the upload runs `id` and returns uid=33(www-data)."
	rep.Findings[0].Impact = "Anyone on the internet can run commands on the upload host."
	rep.Submission = &Submission{FindingID: 2, Program: "Example Corp", Platform: "hackerone",
		Asset:    &bounty.Asset{Type: bounty.AssetWildcard, Value: "*.example.com", MaxSeverity: "critical"},
		Severity: "critical", SeverityBasis: "the program's rubric, as the operator rated it: full compromise",
		Steps: []string{"Run `nuclei` with `{\"target\":\"https://upload.example.com\"}` (tool run #7).",
			"Send `POST api.example.com/upload` → 201 (captured exchange #31)."}}
	return rep
}

func TestGoldenBountyReport(t *testing.T) {
	compareGolden(t, "bounty.golden.md", renderProfile(t, bountyReport(), FormatMarkdown, ProfileBounty))
	compareGolden(t, "bounty.golden.json", renderProfile(t, bountyReport(), FormatJSON, ProfileBounty))
}

func TestBountySubmissionStatesWhatStandsInTheWay(t *testing.T) {
	for _, c := range []struct {
		name string
		edit func(*Report)
		want []string
	}{
		{"out of scope", func(r *Report) {
			r.Submission.OutOfScope = &bounty.Asset{Type: bounty.AssetDomain, Value: "upload.example.com"}
		}, []string{"`upload.example.com` is **out of the program's scope**: it lists `upload.example.com` (domain) as out of scope",
			"- The target is out of the program's scope: do not submit it."}},
		{"not covered", func(r *Report) { r.Submission.Asset = nil },
			[]string{"`upload.example.com`: **no in-scope asset of the program covers it**", "- No in-scope asset of the program covers"}},
		{"named as listed, not eligible", func(r *Report) {
			ineligible := false
			r.Submission.Asset = &bounty.Asset{Type: bounty.AssetDomain, Value: "upload.example.com", Eligible: &ineligible}
		}, []string{"**Asset:** `upload.example.com` (domain), as the program lists it  \n", "not eligible for a bounty"}},
		{"not a program", func(r *Report) { r.Submission.Program, r.Submission.Asset = "", nil },
			[]string{"**Program:** none", "**Asset:** `upload.example.com`  \n", "- The engagement's authorization is not a bounty program"}},
		{"unrated, recorded before, nothing linked", func(r *Report) {
			r.Submission.Severity, r.Submission.SeverityBasis, r.Submission.Steps = "CRITICAL", unrated, nil
			r.Submission.Earlier = []EarlierFinding{{ID: 1, EngagementID: 7, Status: "remediated"}}
			r.Findings[0].Proof, r.Findings[0].Impact, r.Findings[0].Remediation, r.Findings[0].Description = "", "", "", ""
		}, []string{"**Severity:** CRITICAL, from the finding's severity", "- Rate it in the program's rubric: pass program_severity.",
			"finding #1 of engagement #7 (remediated)", "No tool run or captured HTTP exchange is linked",
			"**Proof.** _None was recorded", "_No impact was recorded", "_No fix was recorded", "_No description was recorded"}},
	} {
		rep := bountyReport()
		c.edit(&rep)
		out := renderProfile(t, rep, FormatMarkdown, ProfileBounty)
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: submission lacks %q:\n%s", c.name, want, out)
			}
		}
		if strings.Contains(out, "Nothing in the record stands in the way") {
			t.Errorf("%s: a submission with something in the way says nothing is", c.name)
		}
	}
}

func TestProfileAndFindingMustAgree(t *testing.T) {
	var b strings.Builder
	if err := NewCoreReporter().Render(t.Context(), &b, goldenReport(), FormatMarkdown, ProfileBounty); !errors.Is(err, ErrProfileArguments) ||
		!strings.Contains(err.Error(), "name it with finding_id") {
		t.Errorf("bounty without a finding: err = %v", err)
	}
	if _, err := ForProfile(bountyReport(), ProfileExec); !errors.Is(err, ErrProfileArguments) {
		t.Errorf("exec for one finding: err = %v, want ErrProfileArguments", err)
	}
	if b.Len() != 0 {
		t.Error("a refused profile wrote output")
	}
}

func TestRating(t *testing.T) {
	program := &bounty.Imported{Program: bounty.Program{Rubric: map[string]string{"critical": "full compromise", "high": "data exposure"}}}
	f := Finding{Severity: "HIGH"}
	for _, c := range []struct {
		program       *bounty.Imported
		chosen        string
		severity, err string
	}{
		{program, "", "HIGH", ""},
		{program, " Critical ", "critical", ""},
		{program, "p1", "", `"p1" is not one of the program's ratings (critical, high)`},
		{nil, "critical", "", "not a bounty program"},
		{&bounty.Imported{}, "critical", "", "records no rubric"},
	} {
		sev, _, err := rating(f, c.program, c.chosen)
		if sev != c.severity || (c.err == "") != (err == nil) || (err != nil && (!errors.Is(err, ErrProgramSeverity) ||
			!strings.Contains(err.Error(), c.err))) {
			t.Errorf("rating(%q) = (%q, %v), want (%q, %q)", c.chosen, sev, err, c.severity, c.err)
		}
	}
}

func TestSteps(t *testing.T) {
	created := 201
	got := steps([]pgdb.ToolRun{
		{ID: 9, ToolName: "curl", Args: map[string]any{"url": "https://upload.example.com/x.php"}},
		{ID: 7, ToolName: "nuclei"},
	}, []ExchangeRef{{ID: 31, Method: "POST", Host: "upload.example.com", Path: "/upload", Status: &created}})
	want := []string{
		"Run `nuclei` (tool run #7).",
		"Run `curl` with `{\"url\":\"https://upload.example.com/x.php\"}` (tool run #9).",
		"Send `POST upload.example.com/upload` → 201 (captured exchange #31).",
	}
	if !slices.Equal(got, want) {
		t.Errorf("steps =\n%q\nwant\n%q", got, want)
	}
	if got := steps(nil, nil); got == nil || len(got) != 0 {
		t.Errorf("no steps = %#v, want an empty list", got)
	}
}

// An export that names no program is named by the authorization's client.
func TestProgramOf(t *testing.T) {
	export := &bounty.Imported{Program: bounty.Program{Platform: "hackerone"}}
	if name, platform := programOf(export, &AuthorizationSummary{ClientName: "Example Corp"}); name != "Example Corp" || platform != "hackerone" {
		t.Errorf("programOf(export) = %q, %q", name, platform)
	}
	if name, _ := programOf(export, nil); name != "" {
		t.Errorf("programOf(export, no authorization) = %q", name)
	}
}
