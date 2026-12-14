package report

import (
	"fmt"
	"slices"
	"strings"

	"tester-harness/internal/assetgraph"
)

// writeHostsAndServices is the engagement's hosts, each with its services
// and the findings and attempts whose targets name them, read from the asset
// graph; then what no host accounts for.
func writeHostsAndServices(b *strings.Builder, rep Report) {
	g := rep.AssetGraph
	if g == nil {
		return
	}
	b.WriteString("## Hosts & services\n\n")
	nodes := map[string]assetgraph.Node{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n
	}
	// under lists the nodes of kind whose edges point at id.
	under := func(id string, kinds ...assetgraph.Kind) []assetgraph.Node {
		var out []assetgraph.Node
		for _, e := range g.Edges {
			if n := nodes[e.From]; e.To == id && slices.Contains(kinds, n.Kind) {
				out = append(out, n)
			}
		}
		return out
	}
	var hosts, loose []assetgraph.Node
	for _, n := range g.Nodes {
		switch {
		case n.Kind == assetgraph.KindHost:
			hosts = append(hosts, n)
		case n.Unattached && (n.Kind == assetgraph.KindFinding || n.Kind == assetgraph.KindAttempt):
			loose = append(loose, n)
		}
	}
	if len(hosts) == 0 {
		b.WriteString("Discovery recorded no hosts.\n\n")
	} else {
		b.WriteString("The hosts discovery found, with the findings and attempts whose recorded targets name them.\n\n")
	}
	for _, h := range hosts {
		fmt.Fprintf(b, "### `%s`", cell(h.Label))
		if h.Hostname != "" && h.Address != "" {
			fmt.Fprintf(b, " (`%s`)", cell(h.Address))
		}
		if h.Criticality != "" {
			fmt.Fprintf(b, ", %s", h.Criticality)
		}
		b.WriteString("\n\n")
		var rows []string
		row := func(what string, of string) {
			rows = append(rows, fmt.Sprintf("| %s | %s | %s |\n", what, listed(under(of, assetgraph.KindFinding)), listed(under(of, assetgraph.KindAttempt))))
		}
		for _, s := range under(h.ID, assetgraph.KindService) {
			row(cell(strings.TrimSpace(fmt.Sprintf("%s %s %s", s.Label, s.Service, s.Version))), s.ID)
		}
		if len(under(h.ID, assetgraph.KindFinding, assetgraph.KindAttempt)) > 0 {
			row("_the host itself_", h.ID)
		}
		if len(rows) == 0 {
			b.WriteString("No services were found on it, and no finding or attempt names it.\n\n")
			continue
		}
		b.WriteString("| Service | Findings | Attempts |\n|---|---|---|\n" + strings.Join(rows, "") + "\n")
	}
	if len(loose) > 0 {
		fmt.Fprintf(b, "**Not tied to a host:** %s. The targets they were recorded against name no host discovery found.\n\n", listed(loose))
	}
}

// listed names findings and attempts, or says there are none.
func listed(nodes []assetgraph.Node) string {
	if len(nodes) == 0 {
		return "—"
	}
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		id := strings.TrimPrefix(n.ID, string(n.Kind)+":")
		name := fmt.Sprintf("%s #%s %s", n.Kind, id, cell(n.Label))
		if n.Kind == assetgraph.KindAttempt {
			name += " (" + nonEmpty(n.Outcome, "no outcome") + ")"
		}
		names = append(names, name)
	}
	return strings.Join(names, "; ")
}
