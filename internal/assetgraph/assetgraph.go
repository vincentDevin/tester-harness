// Package assetgraph derives an engagement's asset graph from what it
// recorded: the domains in its scope, the subdomains and URLs OSINT found,
// the hosts and services discovery found, and the findings and exploit
// attempts against them. It is a function of its inputs and nothing else:
// the same records give the same graph, every edge names the rule that drew
// it and how sure that rule is, and a finding or attempt no host accounts for
// is kept, marked unattached.
package assetgraph

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"tester-harness/internal/assets"
	"tester-harness/internal/sandbox"
)

// Kind is what a node stands for.
type Kind string

// Node kinds, in the order a graph lists them.
const (
	KindDomain    Kind = "domain"
	KindSubdomain Kind = "subdomain"
	KindURL       Kind = "url"
	KindHost      Kind = "host"
	KindService   Kind = "service"
	KindFinding   Kind = "finding"
	KindAttempt   Kind = "attempt"
)

var kindOrder = []Kind{KindDomain, KindSubdomain, KindURL, KindHost, KindService, KindFinding, KindAttempt}

// Confidence is how sure the rule that drew an edge is: exact, from the
// records' own values, or declared by an operator.
type Confidence string

const (
	Exact    Confidence = "exact"
	Declared Confidence = "declared"
)

// Rules that draw edges.
const (
	RuleLabelSuffix   = "label_suffix"   // a subdomain of a scope domain
	RuleHostname      = "hostname"       // a name a host row records as its hostname
	RuleURLHost       = "url_host"       // a URL's host is a host's name or address
	RuleServiceOf     = "service_of"     // a service discovery found on a host
	RuleTargetService = "target_service" // a target names a host and a port it has a service on
	RuleTargetHost    = "target_host"    // a target names a host
	RuleFindingID     = "finding_id"     // an attempt made against a finding
	RuleKillChain     = "kill_chain"     // an operator linked two findings
)

// DeterminismNotice says how a graph was made.
const DeterminismNotice = "This asset graph is derived from the engagement's records: its scope, OSINT, discovery, findings, " +
	"exploit attempts and operator-declared links. No language model produced or altered it, and the same records always " +
	"give the same graph. Each edge names the rule that drew it."

// Facts are the records a graph is derived from.
type Facts struct {
	EngagementID int64
	// Domains are the domains in the engagement's scope.
	Domains []string
	// Subdomains and URLs are what OSINT found.
	Subdomains []string
	URLs       []string
	Hosts      []Host
	Findings   []Finding
	Attempts   []Attempt
	Links      []Link
	// Classes are the asset classes in force; a host carries the one it
	// resolves to.
	Classes []assets.Class
}

// Host is a host discovery found, with its services.
type Host struct {
	ID       int64
	Address  string
	Hostname string
	Services []Service
}

// Service is a service found on a host.
type Service struct {
	Port    int
	Proto   string
	Name    string
	Version string
}

// Finding is a finding and the target it was recorded against.
type Finding struct {
	ID       int64
	Title    string
	Severity string
	Status   string
	Target   string
}

// Attempt is an exploit attempt: its target, and the finding it was made
// against, if any (0 when none).
type Attempt struct {
	ID        int64
	FindingID int64
	Target    string
	Technique string
	Outcome   string
	Proven    bool
}

// Link is an operator-declared link between two findings.
type Link struct {
	From, To int64
	Relation string
	Note     string
}

// Node is one asset, finding or attempt.
type Node struct {
	ID    string `json:"id"`
	Kind  Kind   `json:"kind"`
	Label string `json:"label"`
	// Unattached marks a subdomain, URL, finding or attempt no host accounts
	// for.
	Unattached bool `json:"unattached,omitempty"`

	Address     string `json:"address,omitempty"`
	Hostname    string `json:"hostname,omitempty"`
	Criticality string `json:"criticality,omitempty"`
	Port        int    `json:"port,omitempty"`
	Proto       string `json:"proto,omitempty"`
	Service     string `json:"service,omitempty"`
	Version     string `json:"version,omitempty"`
	Severity    string `json:"severity,omitempty"`
	Status      string `json:"status,omitempty"`
	Target      string `json:"target,omitempty"`
	Technique   string `json:"technique,omitempty"`
	Outcome     string `json:"outcome,omitempty"`
	Proven      bool   `json:"proven,omitempty"`
}

// Edge joins a node to the one it belongs to or follows from.
type Edge struct {
	From       string     `json:"from"`
	To         string     `json:"to"`
	Rule       string     `json:"rule"`
	Confidence Confidence `json:"confidence"`
	Relation   string     `json:"relation,omitempty"`
	Note       string     `json:"note,omitempty"`
}

// Graph is an engagement's asset graph.
type Graph struct {
	EngagementID int64  `json:"engagement_id"`
	Nodes        []Node `json:"nodes"`
	Edges        []Edge `json:"edges"`
	Notice       string `json:"notice"`
}

// builder collects nodes and edges, the first of each by id kept.
type builder struct {
	nodes map[string]Node
	edges map[Edge]bool
	// byName finds a host by its address or hostname.
	byName map[string]Host
}

func (b *builder) node(n Node) {
	if _, seen := b.nodes[n.ID]; !seen {
		b.nodes[n.ID] = n
	}
}

func (b *builder) edge(e Edge) { b.edges[e] = true }

// Derive derives the graph of the facts.
func Derive(f Facts) Graph {
	b := &builder{nodes: map[string]Node{}, edges: map[Edge]bool{}, byName: map[string]Host{}}
	domains := names(f.Domains)
	for _, d := range domains {
		b.node(Node{ID: id(KindDomain, d), Kind: KindDomain, Label: d})
	}
	for _, h := range f.Hosts {
		b.host(h, f.Classes)
	}
	for _, s := range names(f.Subdomains) {
		n := Node{ID: id(KindSubdomain, s), Kind: KindSubdomain, Label: s, Unattached: true}
		if d := parent(s, domains); d != "" {
			b.edge(Edge{From: n.ID, To: id(KindDomain, d), Rule: RuleLabelSuffix, Confidence: Exact})
		}
		if h, ok := b.byName[s]; ok && h.Hostname == s {
			b.edge(Edge{From: n.ID, To: hostID(h), Rule: RuleHostname, Confidence: Exact})
			n.Unattached = false
		}
		b.node(n)
	}
	for _, u := range f.URLs {
		if u = strings.TrimSpace(u); u == "" {
			continue
		}
		n := Node{ID: id(KindURL, u), Kind: KindURL, Label: u, Unattached: true}
		if host, _, _ := sandbox.TargetHostPort(u); host != "" {
			if h, ok := b.byName[host]; ok {
				b.edge(Edge{From: n.ID, To: hostID(h), Rule: RuleURLHost, Confidence: Exact})
				n.Unattached = false
			}
		}
		b.node(n)
	}
	for _, fi := range f.Findings {
		n := Node{ID: findingID(fi.ID), Kind: KindFinding, Label: fi.Title, Severity: fi.Severity, Status: fi.Status, Target: fi.Target}
		n.Unattached = !b.target(n.ID, fi.Target)
		b.node(n)
	}
	for _, at := range f.Attempts {
		n := Node{ID: id(KindAttempt, fmt.Sprint(at.ID)), Kind: KindAttempt, Label: at.Technique, Target: at.Target,
			Technique: at.Technique, Outcome: at.Outcome, Proven: at.Proven}
		attached := b.target(n.ID, at.Target)
		if _, ok := b.nodes[findingID(at.FindingID)]; ok && at.FindingID != 0 {
			b.edge(Edge{From: n.ID, To: findingID(at.FindingID), Rule: RuleFindingID, Confidence: Exact})
			attached = true
		}
		n.Unattached = !attached
		b.node(n)
	}
	for _, l := range f.Links {
		from, to := findingID(l.From), findingID(l.To)
		_, okFrom := b.nodes[from]
		_, okTo := b.nodes[to]
		if okFrom && okTo {
			b.edge(Edge{From: from, To: to, Rule: RuleKillChain, Confidence: Declared, Relation: l.Relation, Note: l.Note})
		}
	}
	return b.graph(f.EngagementID)
}

// host adds a host, its services, and the class it resolves to.
func (b *builder) host(h Host, classes []assets.Class) {
	h.Address, h.Hostname = strings.ToLower(strings.TrimSpace(h.Address)), strings.ToLower(strings.TrimSpace(h.Hostname))
	n := Node{ID: hostID(h), Kind: KindHost, Label: cmp.Or(h.Hostname, h.Address), Address: h.Address, Hostname: h.Hostname}
	for _, name := range []string{h.Hostname, h.Address} {
		if r := assets.Resolve(classes, name); name != "" && r.Known {
			n.Criticality = string(r.Class.Criticality)
			break
		}
	}
	b.node(n)
	for _, name := range []string{h.Address, h.Hostname} {
		if _, taken := b.byName[name]; name != "" && !taken {
			b.byName[name] = h
		}
	}
	for _, s := range h.Services {
		sid := serviceID(h, s.Port, s.Proto)
		b.node(Node{ID: sid, Kind: KindService, Label: fmt.Sprintf("%d/%s", s.Port, s.Proto), Port: s.Port, Proto: s.Proto,
			Service: s.Name, Version: s.Version})
		b.edge(Edge{From: sid, To: n.ID, Rule: RuleServiceOf, Confidence: Exact})
	}
}

// target ties node from to the service or host its target names, and
// reports whether it could.
func (b *builder) target(from, target string) bool {
	host, port, _ := sandbox.TargetHostPort(target)
	h, ok := b.byName[host]
	if host == "" || !ok {
		return false
	}
	if port != 0 {
		for _, s := range h.Services {
			if s.Port == port {
				b.edge(Edge{From: from, To: serviceID(h, s.Port, s.Proto), Rule: RuleTargetService, Confidence: Exact})
				return true
			}
		}
	}
	b.edge(Edge{From: from, To: hostID(h), Rule: RuleTargetHost, Confidence: Exact})
	return true
}

// graph lists the nodes by kind, then id, and the edges in order.
func (b *builder) graph(engagementID int64) Graph {
	g := Graph{EngagementID: engagementID, Notice: DeterminismNotice, Nodes: []Node{}, Edges: []Edge{}}
	for _, n := range b.nodes {
		g.Nodes = append(g.Nodes, n)
	}
	slices.SortFunc(g.Nodes, func(a, b Node) int {
		return cmp.Or(cmp.Compare(slices.Index(kindOrder, a.Kind), slices.Index(kindOrder, b.Kind)), cmp.Compare(a.ID, b.ID))
	})
	for e := range b.edges {
		g.Edges = append(g.Edges, e)
	}
	slices.SortFunc(g.Edges, func(a, b Edge) int {
		return cmp.Or(cmp.Compare(a.From, b.From), cmp.Compare(a.To, b.To), cmp.Compare(a.Rule, b.Rule), cmp.Compare(a.Relation, b.Relation))
	})
	return g
}

// names are the distinct, lower-cased, non-empty names, sorted.
func names(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), "."); s != "" && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// parent is the longest domain name is a subdomain of, by whole labels.
func parent(name string, domains []string) string {
	best := ""
	for _, d := range domains {
		if strings.HasSuffix(name, "."+d) && len(d) > len(best) {
			best = d
		}
	}
	return best
}

func id(k Kind, key string) string { return string(k) + ":" + key }
func findingID(n int64) string     { return id(KindFinding, fmt.Sprint(n)) }
func hostID(h Host) string         { return id(KindHost, fmt.Sprint(h.ID)) }
func serviceID(h Host, port int, proto string) string {
	return id(KindService, fmt.Sprintf("%d/%d/%s", h.ID, port, proto))
}
