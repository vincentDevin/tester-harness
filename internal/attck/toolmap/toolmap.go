// Package toolmap maps each offensive tool the harness exposes to the MITRE
// ATT&CK Enterprise technique(s) it exercises. It is the denominator for
// purple-team coverage analysis: once a tool-run is attributed to techniques,
// the coverage grid can ask "was this technique detected?" and report blind
// spots.
//
// The mapping is intentionally conservative — only tools with a clear ATT&CK
// network-attack correspondence are listed (recon, scanning, exploitation,
// credential access, AD/SMB, cloud/container). Reverse-engineering, forensics,
// and stego/CTF tools are omitted rather than forced into an ill-fitting
// technique. Every ID is validated against the pinned attck dataset by the
// package test, so the map can never drift from the catalogue version.
package toolmap

import (
	"sort"

	"tester-harness/internal/attck"
)

// toolTechniques maps a tool name (matching tools/<name>.yaml) to the ATT&CK
// Enterprise technique IDs it exercises.
var toolTechniques = map[string][]string{
	// Recon / discovery
	"nmap":          {"T1046", "T1595.001", "T1018"},
	"nmap-advanced": {"T1046", "T1595.002", "T1018"},
	"masscan":       {"T1595.001", "T1046"},
	"rustscan":      {"T1595.001", "T1046"},
	"arp-scan":      {"T1016", "T1018"},
	"nbtscan":       {"T1018", "T1135"},
	"subfinder":     {"T1590.002", "T1596"},
	"amass":         {"T1590.002", "T1596"},
	"dnsenum":       {"T1590.002"},
	"fierce":        {"T1590.002"},
	"dns_lookup":    {"T1590.002"},
	"crt_sh":        {"T1596.003"},
	"whois":         {"T1596.002"},
	"gau":           {"T1593"},
	"waybackurls":   {"T1593"},
	"hakrawler":     {"T1595.003"},
	"katana":        {"T1595.003"},
	"wafw00f":       {"T1595.002"},
	"grpc-probe":    {"T1046"},
	"grpc-reflect":  {"T1046"},
	"h2-probe":      {"T1046"},
	"h2-resilience": {"T1499"},
	// grpc-call invokes a method rather than enumerating services; it has no
	// clear ATT&CK network-discovery correspondence, so it is left unmapped.
	// h2-request is similarly caller-defined and is not mapped to one technique.
	// h2-smuggle only detects whether a front end and back end disagree on
	// request boundaries; it smuggles nothing, so it is left unmapped too.

	// Web scanning / vulnerability discovery
	"nuclei":              {"T1595.002"},
	"nikto":               {"T1595.002"},
	"wpscan":              {"T1595.002", "T1595.003"},
	"dalfox":              {"T1595.002"},
	"xsser":               {"T1595.002"},
	"dirb":                {"T1595.003"},
	"dirsearch":           {"T1595.003"},
	"feroxbuster":         {"T1595.003"},
	"gobuster":            {"T1595.003"},
	"ffuf":                {"T1595.003"},
	"wfuzz":               {"T1595.003"},
	"arjun":               {"T1595.003"},
	"paramspider":         {"T1595.003"},
	"x8":                  {"T1595.003"},
	"graphql-scanner":     {"T1595.002"},
	"api-fuzzer":          {"T1595.002"},
	"api-schema-analyzer": {"T1595.002"},
	"dotdotpwn":           {"T1190"},
	"http-framework-test": {"T1190"},
	"http-intruder":       {"T1190"},

	// Exploitation
	"sqlmap":     {"T1190"},
	"metasploit": {"T1190", "T1210"},
	"msfvenom":   {"T1587.001"},

	// Credential access / adversary-in-the-middle
	"hydra":     {"T1110"},
	"john":      {"T1110.002"},
	"hashcat":   {"T1110.002"},
	"fcrackzip": {"T1110.002"},
	"pdfcrack":  {"T1110.002"},
	"responder": {"T1557.001"},
	"netexec":   {"T1110", "T1021.002", "T1021.006"},
	"mimikatz":  {"T1003.001"},

	// Active Directory / Windows / SMB
	"impacket":      {"T1021.002", "T1003", "T1558.003"},
	"bloodhound":    {"T1087.002", "T1482"},
	"enum4linux":    {"T1087", "T1135", "T1069"},
	"enum4linux-ng": {"T1087", "T1135", "T1069"},
	"smbmap":        {"T1135", "T1021.002"},
	"rpcclient":     {"T1087", "T1135"},
	"winpeas":       {"T1082", "T1057", "T1083"},
	"linpeas":       {"T1082", "T1057", "T1083"},

	// Cloud / container
	"prowler":               {"T1526", "T1580"},
	"scout-suite":           {"T1526", "T1580"},
	"cloudmapper":           {"T1526", "T1580"},
	"pacu":                  {"T1526", "T1078.004"},
	"trivy":                 {"T1595.002"},
	"checkov":               {"T1595.002"},
	"terrascan":             {"T1595.002"},
	"kube-bench":            {"T1595.002"},
	"kube-hunter":           {"T1613", "T1595.002"},
	"docker-bench-security": {"T1595.002"},
}

// Techniques returns the ATT&CK technique IDs a tool exercises, normalized and
// sorted. Returns nil when the tool has no mapping.
func Techniques(tool string) []string {
	ids := toolTechniques[tool]
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		out = append(out, attck.Normalize(id))
	}
	sort.Strings(out)
	return out
}

// All returns a copy of the full tool→techniques map with normalized IDs.
func All() map[string][]string {
	out := make(map[string][]string, len(toolTechniques))
	for tool := range toolTechniques {
		out[tool] = Techniques(tool)
	}
	return out
}
