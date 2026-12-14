// Package opsecprofile describes, honestly, what footprint the harness leaves
// during an authorized engagement — so an operator (or the client brain) can
// reason about detectability and validate that a defensive stack catches it.
//
// tester-harness implements no C2 listener, webshell manager, or implant beacon,
// and does not persist on targets — no beaconing, no persistence by design. So
// implant, webshell and C2-beacon detection signatures describe code that does
// not exist in this project and will not match a tester-harness engagement. The
// real footprint is the offensive tools it runs plus its container-isolated,
// MCP-driven execution model.
package opsecprofile

// Fragility expresses how easily a signal can be changed/suppressed.
const (
	FragilityLow    = "low"    // inherent to the design; hard to hide
	FragilityMedium = "medium" // reducible via config (rate limits, self-hosted infra)
	FragilityHigh   = "high"   // trivially changed (flags, headers)
	FragilityNA     = "n/a"    // not target-observable
)

// Indicator kinds: the shape of footprint a defender can match on.
const (
	IndicatorUserAgent    = "user_agent"
	IndicatorURIPath      = "uri_path"
	IndicatorHeader       = "header"
	IndicatorDNSName      = "dns_name"
	IndicatorArtifactName = "artifact_name"
	IndicatorTiming       = "timing"
	// IndicatorH2Fingerprint is an HTTP/2 client fingerprint in the Akamai
	// format an HTTP/2-terminating edge computes.
	IndicatorH2Fingerprint = "h2_fingerprint"
)

// Indicator is the machine-readable form of a Signal: a RE2 Pattern tested
// against the named event Field, so a signal can be matched against recorded
// evidence rather than only read as prose. A timing (or otherwise behavioural)
// indicator carries a Kind but no Field or Pattern.
type Indicator struct {
	Kind    string `json:"kind"`
	Field   string `json:"field,omitempty"`
	Pattern string `json:"pattern,omitempty"`
}

// Signal is one observable the harness (or the tools it runs) emits.
type Signal struct {
	ID        string `json:"id"`
	Category  string `json:"category"`            // process | network | web | timing | sandbox | note
	Signal    string `json:"signal"`              // what a defender can observe
	Source    string `json:"source"`              // where it comes from
	Technique string `json:"technique,omitempty"` // ATT&CK ID, when applicable
	Detection string `json:"detection"`           // how a defender catches it
	Fragility string `json:"fragility"`
	// Indicators are the machine-readable tells for this signal, for matching
	// against recorded evidence (empty when the signal is not target-observable).
	Indicators []Indicator `json:"indicators,omitempty"`
}

var signals = []Signal{
	{
		ID:        "web-tool-user-agent",
		Category:  "web",
		Signal:    "Default User-Agent names the tool (e.g. 'sqlmap', 'Nuclei', 'WPScan', 'Nikto', 'ffuf', 'feroxbuster', 'gobuster', 'httpx').",
		Source:    "web scanners and fuzzers run in the sandbox",
		Technique: "T1595.002",
		Detection: "WAF / reverse-proxy User-Agent rules; this is the single easiest tell to catch and the easiest to change.",
		Fragility: FragilityHigh,
		Indicators: []Indicator{
			{Kind: IndicatorUserAgent, Field: "user_agent", Pattern: `(?i)\b(sqlmap|nuclei|wpscan|nikto|ffuf|feroxbuster|gobuster|httpx|nmap|masscan|dirb|wfuzz)\b`},
		},
	},
	{
		ID:        "scan-rhythm",
		Category:  "timing",
		Signal:    "Machine-speed request bursts, often at a fixed cadence, far faster and more regular than a human.",
		Source:    "scanners/fuzzers driven by the scheduler or the brain",
		Technique: "T1595",
		Detection: "rate / behavioral analytics (requests-per-second, fixed inter-request timing, breadth of endpoints).",
		Fragility: FragilityMedium,
		Indicators: []Indicator{
			{Kind: IndicatorTiming}, // behavioural: a cadence, not a field match
		},
	},
	{
		ID:        "oast-callback",
		Category:  "network",
		Signal:    "Out-of-band interaction callbacks (DNS/HTTP) to an OAST domain when testing for blind/SSRF/RCE issues.",
		Source:    "interactsh and dnslog tools",
		Technique: "T1595.002",
		Detection: "DNS/HTTP egress to known OAST domains (agentic-attack-detections general/ and behaviors/ dns_query rules).",
		Fragility: FragilityMedium,
		Indicators: []Indicator{
			{Kind: IndicatorDNSName, Field: "dns_name", Pattern: `(?i)(interactsh|oast|dnslog|burpcollaborator|canarytokens)`},
		},
	},
	{
		ID:       "h2-engine-client-fingerprint",
		Category: "network",
		Signal: "Every connection the native HTTP/2 engine opens (h2-probe, h2-request, h2-resilience, h2-smuggle) " +
			"starts the same way: SETTINGS HEADER_TABLE_SIZE 4096 and MAX_HEADER_LIST_SIZE 65536, no connection " +
			"WINDOW_UPDATE, no PRIORITY, and request pseudo-headers in the order :method, :scheme, :authority, :path. " +
			"Its Akamai-format fingerprint, 1:4096;6:65536|0|0|m,s,a,p, matches no browser or common client.",
		Source: "internal/h2engine (ClientFingerprint)",
		Detection: "An HTTP/2-terminating edge (CDN, WAF or reverse proxy) that computes Akamai-style HTTP/2 " +
			"fingerprints matches it exactly. Web server access logs and the usual SIEM log sources record no " +
			"SETTINGS frames or pseudo-header order, so they don't see it.",
		Fragility: FragilityMedium,
		Indicators: []Indicator{
			{Kind: IndicatorH2Fingerprint, Field: "h2_fingerprint", Pattern: `^1:4096;6:65536\|0\|0\|m,s,a,p$`},
		},
	},
	{
		ID:        "sandbox-execution",
		Category:  "sandbox",
		Signal:    "Offensive tools execute inside a Kali container launched with apparmor=unconfined and NET_ADMIN/NET_RAW, invoked via `docker exec`.",
		Source:    "the harness sandbox (Dockerfile.sandbox)",
		Detection: "container/EDR telemetry: known attack binaries running in a container, unusual capabilities, raw-socket use.",
		Fragility: FragilityLow,
	},
	{
		ID:        "no-local-agent-parent",
		Category:  "process",
		Signal:    "An attack tool's parent process is the container shell / `docker exec` — NOT a coding-agent CLI on the target host.",
		Source:    "the MCP-server architecture (the brain drives tools remotely over MCP)",
		Detection: "The common 'AI coding-agent CLI spawns an attack tool' process-tree detection (agentic-attack-detections behaviors/) does NOT fire for this harness; defenders must watch the container and the network instead.",
		Fragility: FragilityLow,
	},
	{
		ID:        "model-api-traffic-origin",
		Category:  "network",
		Signal:    "LLM/model-API traffic originates from the BRAIN's host (your MCP client), not from the harness or sandbox host.",
		Source:    "the external brain (your MCP client)",
		Technique: "T1588.007",
		Detection: "egress to model-API endpoints from an operator workstation — a tell on the operator side, not the target side.",
		Fragility: FragilityLow,
	},
	{
		ID:        "payload-artifacts",
		Category:  "network",
		Signal:    "Default msfvenom/metasploit payloads and staging patterns when exploitation tools are used.",
		Source:    "payload_tools / msfvenom / metasploit",
		Technique: "T1587.001",
		Detection: "AV/EDR signatures for default Metasploit payloads; T1190/T1210 network signatures.",
		Fragility: FragilityHigh,
		Indicators: []Indicator{
			{Kind: IndicatorArtifactName, Field: "artifact_name", Pattern: `(?i)(meterpreter|msfvenom|metasploit|shikata_ga_nai)`},
		},
	},
	{
		ID:        "mcp-endpoint",
		Category:  "note",
		Signal:    "The harness exposes an MCP endpoint (:8081 /mcp) and a Postgres backend — operator-side infrastructure, not target-facing.",
		Source:    "the harness itself",
		Detection: "not target-observable; protect it with HARNESS_HTTP_TOKEN and network isolation so it is not itself an exposure.",
		Fragility: FragilityNA,
	},
	{
		ID:        "no-c2-or-implant",
		Category:  "note",
		Signal:    "This harness runs tools and records findings; it has no C2 listener, webshell manager, or implant beacon, and does not persist on targets.",
		Source:    "architecture — no C2 listener, beaconing, or persistence by design",
		Detection: "implant, webshell and C2-beacon detection signatures describe code that does not exist here and will not match a tester-harness engagement.",
		Fragility: FragilityNA,
	},
}

// All returns the full OPSEC profile.
func All() []Signal {
	out := make([]Signal, len(signals))
	copy(out, signals)
	return out
}

// ByCategory returns the signals in one category (process|network|web|timing|sandbox|note).
func ByCategory(category string) []Signal {
	var out []Signal
	for _, s := range signals {
		if s.Category == category {
			out = append(out, s)
		}
	}
	return out
}

// Categories returns the distinct categories present, in first-seen order.
func Categories() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range signals {
		if !seen[s.Category] {
			seen[s.Category] = true
			out = append(out, s.Category)
		}
	}
	return out
}
