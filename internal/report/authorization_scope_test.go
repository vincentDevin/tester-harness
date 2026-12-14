package report

import (
	"strings"
	"testing"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
)

func TestRenderAuthorizationScope(t *testing.T) {
	var b strings.Builder
	writeAuthorization(&b, Report{Authorization: &AuthorizationSummary{ID: 1, ScopeSHA256: "abc", Scope: &sandbox.TargetScope{
		CIDRs: []string{"192.0.2.0/24"}, Hostnames: []string{".example.com"}, Deny: &sandbox.Targets{Hostnames: []string{"admin.example.com"}},
	}}})
	got := b.String()
	for _, want := range []string{"machine-checked against the authorization's scope (sha256 `abc`)",
		"it allows `192.0.2.0/24`, `.example.com` except `admin.example.com`."} {
		if !strings.Contains(got, want) {
			t.Errorf("authorization section lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "not machine-checked") {
		t.Errorf("a machine-checked scope was reported as unchecked:\n%s", got)
	}
	if s := targetList(sandbox.TargetScope{URLGlobs: []string{"https://app.example.com/*"}, Deny: &sandbox.Targets{}}); s != "it allows `https://app.example.com/*`" {
		t.Errorf("targetList with an empty deny = %q", s)
	}
}

func TestRenderAssetContext(t *testing.T) {
	var b strings.Builder
	writeAssetContext(&b, Report{})
	if b.Len() != 0 {
		t.Error("a report built without asset classes rendered an asset section")
	}
	writeAssetContext(&b, Report{Assets: &AssetContext{}})
	if !strings.Contains(b.String(), "No asset classes were declared") {
		t.Errorf("empty asset context = %q", b.String())
	}
	b.Reset()
	writeAssetContext(&b, Report{Assets: &AssetContext{Classes: []AssetClassSummary{
		{Criticality: "crown_jewel", Matches: []string{"db.example.com"}, DataClasses: []string{"pci", "pii"}, AvailabilitySensitive: true, DeclaredBy: "roe:7", Note: "billing"},
		{Criticality: "low", Matches: []string{"192.0.2.0/24"}, DeclaredBy: "operator", Durable: true},
	}}})
	for _, want := range []string{"## Asset context (operator-declared)",
		"| crown_jewel | `db.example.com` | pci, pii | yes | roe:7 | billing |",
		"| low | `192.0.2.0/24` | — | no | operator (every engagement on the target) | — |"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("asset context lacks %q:\n%s", want, b.String())
		}
	}
	b.Reset()
	writeFinding(&b, 1, Finding{Title: "x", Asset: "db.example.com", AssetClass: "crown_jewel (hostname db.example.com)"})
	if !strings.Contains(b.String(), "| Asset class | crown_jewel (hostname db.example.com) |") {
		t.Errorf("finding lacks its asset class:\n%s", b.String())
	}
	if s := assetClassOf(nil, "db.example.com"); s != "unclassified" {
		t.Errorf("assetClassOf with no classes = %q", s)
	}
}

func TestRenderExploitPlan(t *testing.T) {
	var b strings.Builder
	three := 3
	writeRoE(&b, Report{RoE: &RoESummary{Current: &RoEVersion{Version: 2, ContentHash: "abc"}, ExploitPlan: []pgdb.PlannedExploit{
		{ExploitPlan: roe.ExploitPlan{Technique: "exploit/multi/http/example", MaxAttempts: &three, Rationale: "verify"}, Used: 1},
		{ExploitPlan: roe.ExploitPlan{Technique: "exploit/unix/other"}, Used: 4},
	}}})
	for _, want := range []string{"| `exploit/multi/http/example` | 1 of 3 | verify |", "| `exploit/unix/other` | 4 (no cap) | — |"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("RoE section lacks %q:\n%s", want, b.String())
		}
	}
}
