package osint

// research.go — renders an engagement's research document (OSINT assets +
// accreted research notes) to markdown. Kept separate from persistence so it is
// a pure, testable function over already-loaded rows.

import (
	"fmt"
	"sort"
	"strings"
	"time"

	pgdb "tester-harness/internal/database/postgres"
)

// ResearchDoc is the fully-loaded input to the markdown renderer.
type ResearchDoc struct {
	EngagementID int64
	Name         string
	Target       string
	Topic        string // "" = all topics
	AssetCounts  map[string]int
	Assets       []pgdb.OSINTAsset // sample, already capped by the caller
	Notes        []pgdb.ResearchNote
	GeneratedAt  time.Time
}

// RenderResearchMarkdown turns a ResearchDoc into a living, human-readable
// markdown record. Notes are grouped by topic, in the order the store returned
// them (topic asc, chronological within a topic).
func RenderResearchMarkdown(d ResearchDoc) string {
	var b strings.Builder

	title := d.Name
	if title == "" {
		title = fmt.Sprintf("engagement %d", d.EngagementID)
	}
	fmt.Fprintf(&b, "# Research document — %s (#%d)\n\n", title, d.EngagementID)
	if d.Target != "" {
		fmt.Fprintf(&b, "**Target:** %s  \n", d.Target)
	}
	if !d.GeneratedAt.IsZero() {
		fmt.Fprintf(&b, "**Generated:** %s  \n", d.GeneratedAt.UTC().Format(time.RFC3339))
	}
	if d.Topic != "" {
		fmt.Fprintf(&b, "**Topic filter:** %s  \n", d.Topic)
	}
	b.WriteString("\n")

	// Asset summary.
	if len(d.AssetCounts) > 0 {
		b.WriteString("## Discovered assets\n\n")
		kinds := make([]string, 0, len(d.AssetCounts))
		for k := range d.AssetCounts {
			kinds = append(kinds, k)
		}
		sort.Strings(kinds)
		for _, k := range kinds {
			fmt.Fprintf(&b, "- **%s:** %d\n", k, d.AssetCounts[k])
		}
		b.WriteString("\n")
		if len(d.Assets) > 0 {
			b.WriteString("<details><summary>Sample assets</summary>\n\n")
			for _, a := range d.Assets {
				src := a.Source
				if src != "" {
					src = " _(" + src + ")_"
				}
				fmt.Fprintf(&b, "- `%s` %s%s\n", a.Kind, a.Value, src)
			}
			b.WriteString("\n</details>\n\n")
		}
	}

	// Notes grouped by topic.
	if len(d.Notes) == 0 {
		b.WriteString("_No research notes recorded yet._\n")
		return b.String()
	}

	lastTopic := ""
	for _, n := range d.Notes {
		if n.Topic != lastTopic {
			fmt.Fprintf(&b, "## %s\n\n", n.Topic)
			lastTopic = n.Topic
		}
		if n.Heading != "" {
			fmt.Fprintf(&b, "### %s\n\n", n.Heading)
		}
		b.WriteString(strings.TrimRight(n.Body, "\n"))
		b.WriteString("\n\n")
		if n.Source != "" {
			fmt.Fprintf(&b, "_source: %s · %s_\n\n", n.Source, n.CreatedAt.UTC().Format(time.RFC3339))
		}
	}
	return b.String()
}
