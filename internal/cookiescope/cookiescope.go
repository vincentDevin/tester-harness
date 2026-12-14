// Package cookiescope checks Set-Cookie headers against public-suffix
// boundaries and the engagement's in-scope domains. It flags cookies whose
// Domain= attribute is a public suffix, does not match the serving host, or
// is wider than the scope allows — the cross-tenant cookie-scope risks that a
// flat host/CIDR scope cannot express.
package cookiescope

import (
	"fmt"
	"net"
	"strings"

	"tester-harness/internal/sandbox"
)

// Findings rules.
const (
	RulePublicSuffixDomain = "cookie_domain_public_suffix"
	RuleDomainMismatch     = "cookie_domain_mismatch"
	RuleWiderThanScope     = "cookie_domain_wider_than_scope"
)

// Finding is one problematic Set-Cookie attribute. Values are never included.
type Finding struct {
	Cookie string `json:"cookie,omitempty"`
	Domain string `json:"domain,omitempty"`
	Rule   string `json:"rule"`
	Reason string `json:"reason"`
}

// Analysis is the result of checking one host's Set-Cookie headers.
type Analysis struct {
	Host                      string    `json:"host"`
	Checked                   int       `json:"checked"`
	Flagged                   int       `json:"flagged"`
	InScopeDomains            []string  `json:"in_scope_domains"`
	InScopeRegistrableDomains []string  `json:"in_scope_registrable_domains"`
	Findings                  []Finding `json:"findings"`
}

func normalizeHost(host string) string {
	h := strings.TrimSpace(host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func normalizeCookieDomain(raw string) string {
	d := strings.TrimSpace(raw)
	d = strings.Trim(d, `"`)
	d = strings.TrimPrefix(d, ".")
	return strings.TrimSuffix(strings.ToLower(d), ".")
}

// parseSetCookie returns the cookie name and every Domain attribute value.
func parseSetCookie(raw string) (name string, domains []string) {
	parts := strings.Split(raw, ";")
	head := strings.TrimSpace(parts[0])
	name = head
	if i := strings.Index(head, "="); i >= 0 {
		name = strings.TrimSpace(head[:i])
	}
	for _, attr := range parts[1:] {
		attr = strings.TrimSpace(attr)
		if attr == "" {
			continue
		}
		key, val, hasEq := strings.Cut(attr, "=")
		if !strings.EqualFold(strings.TrimSpace(key), "Domain") {
			continue
		}
		if !hasEq {
			val = ""
		}
		domains = append(domains, val)
	}
	return name, domains
}

func domainWithinAllowed(domain string, allowed []string, host string) bool {
	if len(allowed) == 0 {
		if r := sandbox.RegistrableDomain(host); r != "" {
			return domain == r || strings.HasSuffix(domain, "."+r)
		}
		return true
	}
	for _, a := range allowed {
		if domain == a || strings.HasSuffix(domain, "."+a) {
			return true
		}
	}
	return false
}

// Analyze checks each Set-Cookie header served by host against the public
// suffix list and the scope's in-scope domains. It never echoes cookie values.
func Analyze(host string, setCookies []string, scope sandbox.Scope) Analysis {
	h := normalizeHost(host)
	hostIP := net.ParseIP(h) != nil
	allowed := scope.AllowedDomains()
	out := Analysis{
		Host:                      h,
		Checked:                   len(setCookies),
		InScopeDomains:            allowed,
		InScopeRegistrableDomains: scope.RegistrableDomains(),
		Findings:                  []Finding{},
	}
	if out.InScopeDomains == nil {
		out.InScopeDomains = []string{}
	}
	if out.InScopeRegistrableDomains == nil {
		out.InScopeRegistrableDomains = []string{}
	}
	for _, raw := range setCookies {
		name, domains := parseSetCookie(raw)
		for _, rawDomain := range domains {
			d := normalizeCookieDomain(rawDomain)
			f := Finding{Cookie: name, Domain: d}
			switch {
			case d == "":
				f.Rule = RuleDomainMismatch
				f.Reason = fmt.Sprintf("cookie %q has an empty Domain attribute; browsers reject it", name)
			case sandbox.IsPublicSuffix(d):
				f.Rule = RulePublicSuffixDomain
				f.Reason = fmt.Sprintf("Domain=%s is a public suffix; a cookie set there spans separate sites/tenants", d)
			case hostIP || (h != d && !strings.HasSuffix(h, "."+d)):
				f.Rule = RuleDomainMismatch
				f.Reason = fmt.Sprintf("Domain=%s does not domain-match host %s; browsers reject the cookie", d, h)
			case !domainWithinAllowed(d, allowed, h):
				f.Rule = RuleWiderThanScope
				f.Reason = fmt.Sprintf("Domain=%s is wider than the in-scope domains %s", d, strings.Join(allowed, ", "))
			default:
				continue
			}
			out.Findings = append(out.Findings, f)
		}
	}
	out.Flagged = len(out.Findings)
	return out
}
