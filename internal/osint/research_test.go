package osint

import (
	"strings"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

func TestRenderResearchMarkdown(t *testing.T) {
	doc := ResearchDoc{
		EngagementID: 7,
		Name:         "Acme",
		Target:       "example.com",
		AssetCounts:  map[string]int{"subdomain": 3, "url": 10},
		Assets: []pgdb.OSINTAsset{
			{Kind: "subdomain", Value: "www.example.com", Source: "osint:crt_sh"},
		},
		Notes: []pgdb.ResearchNote{
			{Topic: "general", Heading: "", Body: "some context", Source: "manual", CreatedAt: time.Unix(0, 0)},
			{Topic: "whois:example.com", Heading: "WHOIS", Body: "- **Registrar:** X", Source: "osint_sweep", CreatedAt: time.Unix(0, 0)},
		},
		GeneratedAt: time.Unix(0, 0),
	}
	md := RenderResearchMarkdown(doc)

	for _, want := range []string{
		"# Research document — Acme (#7)",
		"**Target:** example.com",
		"## Discovered assets",
		"- **subdomain:** 3",
		"- **url:** 10",
		"www.example.com",
		"## general",
		"some context",
		"## whois:example.com",
		"### WHOIS",
		"- **Registrar:** X",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("rendered markdown missing %q\n---\n%s", want, md)
		}
	}
}

func TestRenderResearchMarkdownEmpty(t *testing.T) {
	md := RenderResearchMarkdown(ResearchDoc{EngagementID: 1})
	if !strings.Contains(md, "engagement 1") || !strings.Contains(md, "No research notes recorded yet") {
		t.Errorf("empty doc render = %q", md)
	}
}
