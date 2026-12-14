package report

import (
	"errors"
	"strings"
	"testing"
)

// disclosureReport is the golden report as an advisory: a product its CVE
// match established for the first finding, a false positive to leave out,
// a timeline given out of order, and credits.
func disclosureReport() Report {
	rep := goldenReport()
	rep.Findings[0].Affected = []AffectedProduct{{CVE: "CVE-2026-0001", Product: "example-upload", Version: "2.4.0"}}
	rep.Findings[0].Proof = "The response to the upload runs `id` and returns uid=33(www-data)."
	rep.Findings = append(rep.Findings, Finding{ID: 9, Title: "Banner reveals a version", Severity: "INFO", Status: "false_positive"})
	adv, err := NewAdvisory([]TimelineEntry{
		{Date: "2026-04-01", Event: "Fix released in 2.4.1"},
		{Date: "2026-03-16", Event: "Reported to the vendor"},
	}, "Found by the example.org security team.", false)
	if err != nil {
		panic(err)
	}
	rep.Advisory = adv
	return rep
}

func TestGoldenDisclosureReport(t *testing.T) {
	compareGolden(t, "disclosure.golden.md", renderProfile(t, disclosureReport(), FormatMarkdown, ProfileDisclosure))
	compareGolden(t, "disclosure.golden.json", renderProfile(t, disclosureReport(), FormatJSON, ProfileDisclosure))
}

// A withheld proof of concept is in neither format: no proof, no tools, no
// requests.
func TestDisclosureWithholdsTheProofOfConcept(t *testing.T) {
	rep := disclosureReport()
	rep.Advisory.WithholdPoC = true
	for _, format := range []string{FormatMarkdown, FormatJSON} {
		out := renderProfile(t, rep, format, ProfileDisclosure)
		for _, absent := range []string{"uid=33", "nuclei", "POST", "/upload", "Banner reveals"} {
			if strings.Contains(out, absent) {
				t.Errorf("%s: a withheld advisory carries %q", format, absent)
			}
		}
	}
	if out := renderProfile(t, rep, FormatMarkdown, ProfileDisclosure); !strings.Contains(out, "Withheld: the proof of concept is not published") {
		t.Error("the advisory does not say the proof of concept is withheld")
	}
}

func TestDisclosureStatesWhatIsMissing(t *testing.T) {
	rep := goldenReport()
	rep.Findings[1].Evidence, rep.Findings[1].Description, rep.Findings[1].Remediation = nil, "", ""
	out := renderProfile(t, rep, FormatMarkdown, ProfileDisclosure)
	for _, want := range []string{"| Affected | not established |", "| CVSS | not scored |", "_Nothing in the record outlines how it was shown._",
		"_No description was recorded._", "_No mitigation was recorded._", "No timeline was given."} {
		if !strings.Contains(out, want) {
			t.Errorf("advisory lacks %q", want)
		}
	}
	if strings.Contains(out, "## Credits") {
		t.Error("an advisory with no credits has a Credits section")
	}
	rep.Findings = nil
	if out := renderProfile(t, rep, FormatMarkdown, ProfileDisclosure); !strings.Contains(out, "This advisory covers no issues") {
		t.Errorf("an empty advisory = %s", out)
	}
}

func TestNewAdvisory(t *testing.T) {
	for _, c := range []struct {
		entry TimelineEntry
		want  string
	}{
		{TimelineEntry{Date: "16 March", Event: "Reported"}, `entry 1: date "16 March" is not YYYY-MM-DD`},
		{TimelineEntry{Date: "2026-03-16", Event: " "}, "entry 1 (2026-03-16) has no event"},
	} {
		if _, err := NewAdvisory([]TimelineEntry{c.entry}, "", false); !errors.Is(err, ErrAdvisory) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("NewAdvisory(%+v) = %v, want %q", c.entry, err, c.want)
		}
	}
	given := []TimelineEntry{{Date: "2026-04-01", Event: "b"}, {Date: "2026-03-16", Event: "a"}}
	adv, err := NewAdvisory(given, " Credit ", true)
	if err != nil || adv.Timeline[0].Event != "a" || adv.Credits != "Credit" || !adv.WithholdPoC || given[0].Event != "b" {
		t.Errorf("NewAdvisory = %+v, %v, want the timeline sorted on a copy and the credits trimmed", adv, err)
	}
	if _, err := ForProfile(disclosureReport(), ProfileTechnical); !errors.Is(err, ErrProfileArguments) {
		t.Errorf("an advisory for the technical profile: err = %v, want ErrProfileArguments", err)
	}
}

// ticketReport is the golden report built for finding #2's ticket.
func ticketReport() Report {
	rep := goldenReport()
	rep.Findings[0].Owner = "Web team"
	rep.Findings[0].Proof = "The response to the upload runs `id` and returns uid=33(www-data)."
	rep.Submission = &Submission{FindingID: 2, Steps: []string{"Run `nuclei` with `{\"target\":\"https://api.example.com\"}` (tool run #7)."}}
	return rep
}

func TestGoldenTicketReport(t *testing.T) {
	compareGolden(t, "ticket.golden.md", renderProfile(t, ticketReport(), FormatMarkdown, ProfileTicket))
	compareGolden(t, "ticket.golden.json", renderProfile(t, ticketReport(), FormatJSON, ProfileTicket))
}

// A ticket carries no proof, steps, arguments or requests, in either format:
// it leaves the harness for another system.
func TestTicketCarriesNoExploitDetail(t *testing.T) {
	for _, format := range []string{FormatMarkdown, FormatJSON} {
		out := renderProfile(t, ticketReport(), format, ProfileTicket)
		for _, absent := range []string{"uid=33", "Run `nuclei`", "\\\"target\\\"", "POST", "/upload", "The upload endpoint executes", "CVSS:3.1"} {
			if strings.Contains(out, absent) {
				t.Errorf("%s: the ticket carries %q", format, absent)
			}
		}
	}
	rep := ticketReport()
	rep.Findings[0].Evidence = []EvidenceRef{{ToolRunID: 4, Tool: "whatweb"}}
	if out := renderProfile(t, rep, FormatMarkdown, ProfileTicket); !strings.Contains(out, "- _no output kept_: tool run #4 (`whatweb`)") {
		t.Errorf("a tool run with no kept output:\n%s", out)
	}
	rep.Findings[0].Evidence, rep.Findings[0].Exchanges, rep.Findings[0].Screenshots = nil, nil, nil
	rep.Findings[0].Priority, rep.Findings[0].Remediation, rep.Findings[0].Owner, rep.Findings[0].DueDate = "", "", "", nil
	out := renderProfile(t, rep, FormatMarkdown, ProfileTicket)
	for _, want := range []string{"**Priority:** not computed  \n", "_No remediation was recorded", "No evidence is attached"} {
		if !strings.Contains(out, want) {
			t.Errorf("ticket lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "**Owner:**") {
		t.Error("a ticket with no owner or due date has an Owner line")
	}
}
