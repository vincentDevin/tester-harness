package report

import (
	"strings"
	"testing"
	"time"
)

func TestRenderRoE(t *testing.T) {
	at := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)
	base := Report{Engagement: EngagementSummary{ID: 7, Name: "acme"}, GeneratedAt: at}

	if md := render(t, base, FormatMarkdown); strings.Contains(md, "Rules of Engagement") {
		t.Error("a report for an engagement with no RoE gained an RoE section")
	}

	signed := base
	signed.RoE = &RoESummary{
		Current:    &RoEVersion{Version: 2, ContentHash: strings.Repeat("b", 64), SignedBy: "op", SignedAt: &at, Attestation: "reviewed with the client"},
		Superseded: []RoEVersion{{Version: 1, ContentHash: strings.Repeat("a", 64), SignedBy: "op", SignedAt: &at}},
	}
	md := render(t, signed, FormatMarkdown)
	for _, want := range []string{
		"## Rules of Engagement", "under Rules of Engagement **v2**, attested by **op** on 2026-03-14T09:00:00Z",
		"| Assurance | attested: a typed name, not a signature |",
		"| Content hash (sha256) | `" + strings.Repeat("b", 64) + "` |", "| Attestation | reviewed with the client |",
		"- v1, `" + strings.Repeat("a", 64) + "`, attested by op",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown lacks %q:\n%s", want, md)
		}
	}
	if strings.Index(md, "## Rules of Engagement") < strings.Index(md, "## Authorization") {
		t.Error("the RoE section must follow the authorization")
	}
	if js := render(t, signed, FormatJSON); !strings.Contains(js, `"content_hash": "`+strings.Repeat("b", 64)) && !strings.Contains(js, `"content_hash":"`+strings.Repeat("b", 64)) {
		t.Errorf("JSON lacks the RoE: %s", js)
	}

	keyID := strings.Repeat("c", 64)
	verified := base
	verified.RoE = &RoESummary{Current: &RoEVersion{Version: 3, ContentHash: "h3", SignedBy: "alice", SignedAt: &at, Assurance: "signed", KeyID: keyID}}
	md = render(t, verified, FormatMarkdown)
	for _, want := range []string{
		"**v3**, signed by **alice** on", "| Assurance | signed: operator signature verified at sign-off |",
		"| Signing key (sha256) | `" + keyID + "` |",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("signed RoE markdown lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "attested") {
		t.Errorf("a signed RoE is described as attested:\n%s", md)
	}

	drafted := base
	drafted.RoE = &RoESummary{Drafted: true}
	if md := render(t, drafted, FormatMarkdown); !strings.Contains(md, "drafted but never signed") {
		t.Errorf("drafted-only RoE:\n%s", md)
	}
	lapsed := base
	lapsed.RoE = &RoESummary{Superseded: []RoEVersion{{Version: 1, ContentHash: "h"}}}
	if md := render(t, lapsed, FormatMarkdown); !strings.Contains(md, "No signed Rules of Engagement are in force") || !strings.Contains(md, "- v1, `h`, attested by —") {
		t.Errorf("no RoE in force:\n%s", md)
	}
}
