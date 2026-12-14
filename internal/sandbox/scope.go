package sandbox

import (
	"fmt"
	"net"
	"net/url"
	"path"
	"strings"
)

type Scope struct {
	CIDRs     []string `json:"cidrs,omitempty"`
	Hostnames []string `json:"hostnames,omitempty"`
	URLGlobs  []string `json:"url_globs,omitempty"`
	// Tenants select the org/project on a shared API host (lower-case
	// selectors, carried from a signed authorization/RoE scope).
	Tenants []string `json:"tenants,omitempty"`
	// DNSPins are operator-signed IPv4 answers for exact scoped hostnames.
	// They let the egress gateway distinguish approved destinations from new
	// addresses returned by DNS.
	DNSPins []DNSPin `json:"dns_pins,omitempty"`

	Deny *Targets `json:"deny,omitempty"`

	Windows []Window `json:"windows,omitempty"`

	RateLimits *RateLimits `json:"rate_limits,omitempty"`

	ForbiddenTools []string `json:"forbidden_tools,omitempty"`

	RequireApproval *ApprovalRules `json:"require_approval,omitempty"`

	DryRun bool `json:"dry_run,omitempty"`

	BoundedHop *Targets `json:"bounded_hop,omitempty" yaml:"bounded_hop,omitempty"`

	// authz is the client authorization the engagement runs under, checked
	// before anything else; see UnderAuthorization.
	authz *AuthorizationRef

	and []Scope

	failClosed bool
}

func (s Scope) HasPolicy() bool {
	return (s.Deny != nil && !s.Deny.IsEmpty()) ||
		len(s.Windows) > 0 ||
		(s.RateLimits != nil && (s.RateLimits.PerMinute > 0 || len(s.RateLimits.PerTool) > 0)) ||
		len(s.ForbiddenTools) > 0 ||
		(s.RequireApproval != nil && !s.RequireApproval.IsEmpty()) ||
		s.DryRun ||
		s.authz != nil ||
		len(s.and) > 0
}

func (s Scope) intersect(sandboxScope Scope) Scope {
	inner := sandboxScope.withBoundedHop()
	inner.failClosed = true

	eff := s
	eff.and = append(append([]Scope{}, s.and...), inner)
	eff.DryRun = s.DryRun || inner.DryRun
	eff.RateLimits = minRateLimits(s.RateLimits, inner.RateLimits)
	return eff
}

func (s Scope) withBoundedHop() Scope {
	if s.BoundedHop == nil || s.BoundedHop.IsEmpty() {
		return s
	}
	s.CIDRs = append(append([]string{}, s.CIDRs...), s.BoundedHop.CIDRs...)
	s.Hostnames = append(append([]string{}, s.Hostnames...), s.BoundedHop.Hostnames...)
	s.URLGlobs = append(append([]string{}, s.URLGlobs...), s.BoundedHop.URLGlobs...)
	return s
}

func minRateLimits(a, b *RateLimits) *RateLimits {
	if a == nil {
		return b
	}
	if b == nil {
		return a
	}
	out := &RateLimits{PerMinute: minCap(a.PerMinute, b.PerMinute)}
	if len(a.PerTool) > 0 || len(b.PerTool) > 0 {
		out.PerTool = make(map[string]int, len(a.PerTool)+len(b.PerTool))
		for k, v := range a.PerTool {
			out.PerTool[k] = v
		}
		for k, v := range b.PerTool {
			out.PerTool[k] = minCap(out.PerTool[k], v)
		}
	}
	return out
}

func minCap(a, b int) int {
	switch {
	case a == 0:
		return b
	case b == 0:
		return a
	case a < b:
		return a
	default:
		return b
	}
}

func (s Scope) IsEmpty() bool {
	return len(s.CIDRs) == 0 && len(s.Hostnames) == 0 && len(s.URLGlobs) == 0
}

func (s Scope) Allow(args []string) error {
	if s.IsEmpty() {
		if s.failClosed {

			return fmt.Errorf("sandbox scope has no allow-list; failing closed (declare an allow-list to permit targets)")
		}
		return nil
	}
	if err := s.ValidateBoundaries(); err != nil {
		return fmt.Errorf("scope misconfigured: %v", err)
	}
	parsedCIDRs, bad := parseCIDRs(s.CIDRs)
	if bad != "" {
		return fmt.Errorf("scope misconfigured: invalid CIDR %q", bad)
	}

	for _, raw := range args {

		token := unwrapArg(raw)
		if token == "" {
			continue
		}
		if !isTargetishToken(token) {
			continue
		}
		host, port, isURL := extractHost(token)
		if host == "" {
			continue
		}
		if isURL {
			if !urlMatches(token, s.URLGlobs) && !hostMatches(host, s.Hostnames, parsedCIDRs) {
				return fmt.Errorf("out-of-scope URL: %q (host=%s)", token, host)
			}
			continue
		}
		if !hostMatches(host, s.Hostnames, parsedCIDRs) {
			if port != "" {
				return fmt.Errorf("out-of-scope target: %s:%s", host, port)
			}
			return fmt.Errorf("out-of-scope target: %s", host)
		}
	}
	return nil
}

// Hosts lists the hosts args name, read as the scope check reads them, once
// each in the order given.
func Hosts(args []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, raw := range args {
		token := unwrapArg(raw)
		if !isTargetishToken(token) {
			continue
		}
		host, _, _ := extractHost(token)
		if key := strings.ToLower(host); host != "" && !seen[key] {
			seen[key] = true
			out = append(out, host)
		}
	}
	return out
}

func unwrapArg(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}

	if strings.HasPrefix(t, "-") && !strings.Contains(t, "=") {
		return ""
	}
	if i := strings.Index(t, "="); i > 0 && strings.HasPrefix(t, "-") {
		t = t[i+1:]
	}
	t = strings.Trim(t, "'\"")
	return t
}

func isTargetishToken(t string) bool {
	if t == "" {
		return false
	}
	if strings.Contains(t, "://") {
		return true
	}
	if net.ParseIP(t) != nil {
		return true
	}

	if !strings.Contains(t, ".") {
		return false
	}
	if strings.ContainsAny(t, " \t") {
		return false
	}

	host := t
	if i := strings.LastIndex(t, ":"); i > 0 {
		host = t[:i]
	}
	if net.ParseIP(host) != nil {
		return true
	}

	for _, r := range host {
		if !(r == '-' || r == '.' || r == '_' || (r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')) {
			return false
		}
	}
	return true
}

func extractHost(t string) (string, string, bool) {
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			return "", "", true
		}
		host := u.Hostname()
		port := u.Port()
		return host, port, true
	}

	if net.ParseIP(t) != nil {
		return t, "", false
	}
	if i := strings.LastIndex(t, ":"); i > 0 {
		host := t[:i]
		port := t[i+1:]

		allDigits := port != ""
		for _, r := range port {
			if r < '0' || r > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			return host, port, false
		}
	}
	return t, "", false
}

// parseCIDRs parses CIDR and bare-IP scope entries, ignoring surrounding
// whitespace and empty entries. bad is the first entry that is neither.
func parseCIDRs(entries []string) (nets []*net.IPNet, bad string) {
	nets = make([]*net.IPNet, 0, len(entries))
	for _, c := range entries {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			ip := net.ParseIP(c)
			if ip == nil {
				return nil, c
			}
			bits := 32
			if ip.To4() == nil {
				bits = 128
			}
			_, n, _ = net.ParseCIDR(fmt.Sprintf("%s/%d", ip.String(), bits))
		}
		nets = append(nets, n)
	}
	return nets, ""
}

// AllowsNetwork reports whether every address of cidr lies inside one of the
// scope's CIDRs, so a subnet of an allowed range is in scope.
func (s Scope) AllowsNetwork(cidr string) bool {
	_, target, err := net.ParseCIDR(strings.TrimSpace(cidr))
	if err != nil {
		return false
	}
	allowed, bad := parseCIDRs(s.CIDRs)
	if bad != "" {
		return false
	}
	tOnes, tBits := target.Mask.Size()
	for _, n := range allowed {
		ones, bits := n.Mask.Size()
		if bits == tBits && ones <= tOnes && n.Contains(target.IP) {
			return true
		}
	}
	return false
}

// scopeHost is a hostname entry's host. Scope is host-level, so a port in the
// entry (app.example.com:8443) names that host.
func scopeHost(entry string) string {
	entry = strings.TrimSpace(entry)
	if host, _, err := net.SplitHostPort(entry); err == nil {
		return host
	}
	return entry
}

func hostMatches(host string, allowedHosts []string, allowedCIDRs []*net.IPNet) bool {
	if ip := net.ParseIP(host); ip != nil {
		for _, n := range allowedCIDRs {
			if n.Contains(ip) {
				return true
			}
		}

		for _, h := range allowedHosts {
			if scopeHost(h) == host {
				return true
			}
		}
		return false
	}
	host = normalizeDomain(host)
	for _, h := range allowedHosts {
		h = strings.ToLower(scopeHost(h))
		if h == host {
			return true
		}

		if strings.HasPrefix(h, ".") && strings.HasSuffix(host, h) && suffixWithinRegistrable(h, host) {
			return true
		}
	}
	return false
}

func urlMatches(raw string, globs []string) bool {
	for _, g := range globs {
		base, wild := urlGlobWildcardBase(g)
		if wild {
			if base == "" || IsPublicSuffix(base) {
				continue
			}
			host, _, isURL := extractHost(raw)
			if !isURL || host == "" || RegistrableDomain(host) != RegistrableDomain(base) {
				continue
			}
		}
		ok, err := path.Match(g, raw)
		if err == nil && ok {
			return true
		}

		if strings.HasSuffix(g, "*") {
			if strings.HasPrefix(raw, strings.TrimSuffix(g, "*")) {
				return true
			}
		}
	}
	return false
}
