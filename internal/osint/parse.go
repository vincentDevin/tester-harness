package osint

// parse.go — parsers that turn the raw stdout of the keyless passive recon
// tools (subfinder, crt_sh, waybackurls, gau, dig, …) into deduplicated,
// structured OSINT assets. These are pure functions: no network, no database,
// no MCP. The Sweeper (sweep.go) owns the orchestration and persistence; these
// helpers only interpret tool output, which keeps them trivially unit-testable
// without a live sandbox.

import (
	"encoding/json"
	"net"
	"regexp"
	"strings"
)

// hostnameRe matches a conservative DNS hostname (at least one label + a TLD of
// two or more letters). It deliberately rejects bare IPs and wildcard labels.
var hostnameRe = regexp.MustCompile(`^(?i)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

// crtShResponse mirrors the JSON emitted by the crt_sh sandbox wrapper
// (tools/crt_sh.yaml). Only the fields we consume are modelled.
type crtShResponse struct {
	Status     string   `json:"status"`
	Domain     string   `json:"domain"`
	Subdomains []string `json:"subdomains"`
}

// normalizeHost lowercases a hostname, strips a trailing dot, a leading
// wildcard label ("*.") and any surrounding whitespace. It returns "" for
// anything that is not a plausible hostname (bare IPs included).
func normalizeHost(s string) string {
	h := strings.ToLower(strings.TrimSpace(s))
	h = strings.TrimSuffix(h, ".")
	h = strings.TrimPrefix(h, "*.")
	if h == "" {
		return ""
	}
	if net.ParseIP(h) != nil {
		return "" // an IP is a host, not a subdomain
	}
	if !hostnameRe.MatchString(h) {
		return ""
	}
	return h
}

// withinDomain reports whether host is the apex domain or a subdomain of it.
// Passive sources (crt.sh wildcard queries especially) routinely return SAN
// entries for unrelated domains; the Sweeper uses this to keep only assets that
// belong to the engagement's own domain.
func withinDomain(host, domain string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if host == "" || domain == "" {
		return false
	}
	return host == domain || strings.HasSuffix(host, "."+domain)
}

// parseSubdomainLines handles the line-oriented output of subfinder / amass
// (one hostname per line, silent mode). Invalid lines are dropped.
func parseSubdomainLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		if h := normalizeHost(line); h != "" {
			out = append(out, h)
		}
	}
	return dedupeFold(out)
}

// parseCrtShSubdomains parses the crt_sh wrapper's JSON. If the body is not the
// expected JSON (crt.sh occasionally returns HTML or an error shape), it falls
// back to scraping hostname-looking tokens from the raw text so a transient
// format change never silently yields zero results.
func parseCrtShSubdomains(raw string) []string {
	var resp crtShResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(raw)), &resp); err == nil && resp.Status != "error" {
		out := make([]string, 0, len(resp.Subdomains))
		for _, s := range resp.Subdomains {
			if h := normalizeHost(s); h != "" {
				out = append(out, h)
			}
		}
		return dedupeFold(out)
	}
	return scrapeHostnames(raw)
}

// scrapeHostnames is the last-resort extractor: it pulls hostname-shaped tokens
// out of arbitrary text.
func scrapeHostnames(raw string) []string {
	tokenRe := regexp.MustCompile(`[A-Za-z0-9*_.-]+`)
	var out []string
	for _, tok := range tokenRe.FindAllString(raw, -1) {
		if h := normalizeHost(tok); h != "" {
			out = append(out, h)
		}
	}
	return dedupeFold(out)
}

// parseURLLines handles waybackurls / gau output (one URL per line). Only
// http(s) URLs are kept.
func parseURLLines(raw string) []string {
	var out []string
	for _, line := range strings.Split(raw, "\n") {
		u := strings.TrimSpace(line)
		if u == "" {
			continue
		}
		low := strings.ToLower(u)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			out = append(out, u)
		}
	}
	return dedupeExact(out)
}

// hostFromURL extracts the lowercased hostname (no port) from an http(s) URL.
// Returns "" if the URL has no parseable host.
func hostFromURL(rawURL string) string {
	u := strings.TrimSpace(rawURL)
	i := strings.Index(u, "://")
	if i < 0 {
		return ""
	}
	u = u[i+3:]
	if j := strings.IndexAny(u, "/?#"); j >= 0 {
		u = u[:j]
	}
	if at := strings.LastIndex(u, "@"); at >= 0 { // strip userinfo
		u = u[at+1:]
	}
	if host, _, err := net.SplitHostPort(u); err == nil {
		u = host
	}
	u = strings.ToLower(strings.TrimSpace(u))
	if u == "" {
		return ""
	}
	return u
}

// dnsRecord is one answer-section row from dns_lookup (dig +noall +answer).
type dnsRecord struct {
	Name  string
	Type  string
	Value string
}

// digAnswerRe matches a dig answer line: NAME TTL CLASS TYPE VALUE.
// Example: "example.com.    300   IN   A   93.184.216.34"
var digAnswerRe = regexp.MustCompile(`^(?i)(\S+)\s+\d+\s+IN\s+([A-Z]+)\s+(.+)$`)

// parseDigAnswers parses dns_lookup output into structured DNS records.
func parseDigAnswers(raw string) []dnsRecord {
	var out []dnsRecord
	for _, line := range strings.Split(raw, "\n") {
		m := digAnswerRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		out = append(out, dnsRecord{
			Name:  strings.TrimSuffix(strings.ToLower(m[1]), "."),
			Type:  strings.ToUpper(m[2]),
			Value: strings.TrimSpace(strings.TrimSuffix(m[3], ".")),
		})
	}
	return out
}

// resolvedIPs returns the distinct A / AAAA values from a set of DNS records.
func resolvedIPs(records []dnsRecord) []string {
	var out []string
	for _, r := range records {
		if (r.Type == "A" || r.Type == "AAAA") && net.ParseIP(r.Value) != nil {
			out = append(out, r.Value)
		}
	}
	return dedupeExact(out)
}

// whoisFields is a compact set of the WHOIS attributes worth recording in a
// research document. Empty fields are omitted by the caller.
type whoisFields struct {
	Registrar   string
	Created     string
	Expires     string
	NameServers []string
}

var (
	reWhoisRegistrar = regexp.MustCompile(`(?im)^\s*Registrar:\s*(.+?)\s*$`)
	reWhoisCreated   = regexp.MustCompile(`(?im)^\s*(?:Creation Date|Registered On|created):\s*(.+?)\s*$`)
	reWhoisExpires   = regexp.MustCompile(`(?im)^\s*(?:Registry Expiry Date|Expiration Date|Expiry Date|paid-till):\s*(.+?)\s*$`)
	reWhoisNS        = regexp.MustCompile(`(?im)^\s*Name Server:\s*(.+?)\s*$`)
)

// parseWhois extracts a handful of high-signal fields from a raw WHOIS record
// for the research document. WHOIS has no standard format, so this is a
// best-effort scrape of the most common field labels; missing fields are fine.
func parseWhois(raw string) whoisFields {
	first := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(raw); m != nil {
			return strings.TrimSpace(m[1])
		}
		return ""
	}
	var ns []string
	for _, m := range reWhoisNS.FindAllStringSubmatch(raw, -1) {
		if v := normalizeHost(m[1]); v != "" {
			ns = append(ns, v)
		}
	}
	return whoisFields{
		Registrar:   first(reWhoisRegistrar),
		Created:     first(reWhoisCreated),
		Expires:     first(reWhoisExpires),
		NameServers: dedupeFold(ns),
	}
}

// dedupeFold removes case-insensitive duplicates, preserving first-seen order.
func dedupeFold(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, s)
	}
	return out
}

// dedupeExact removes exact duplicates, preserving first-seen order.
func dedupeExact(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}
