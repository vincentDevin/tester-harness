package sandbox

import (
	"fmt"
	"net"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// normalizeDomain lower-cases a host, strips a port and a trailing dot.
func normalizeDomain(host string) string {
	h := strings.TrimSpace(host)
	if h == "" {
		return ""
	}
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	h = strings.Trim(h, "[]")
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	return h
}

// RegistrableDomain returns the eTLD+1 of host (publicsuffix list, including
// private suffixes such as github.io or s3.amazonaws.com). It returns "" for
// an IP literal, a single label, or a host that is itself a public suffix.
func RegistrableDomain(host string) string {
	h := normalizeDomain(host)
	if h == "" || net.ParseIP(h) != nil {
		return ""
	}
	d, err := publicsuffix.EffectiveTLDPlusOne(h)
	if err != nil {
		return ""
	}
	return d
}

// IsPublicSuffix reports whether host is itself a public suffix (ICANN or
// private), e.g. com, co.uk, github.io or s3.amazonaws.com. A wildcard at or
// above one of those spans separate registrable domains.
func IsPublicSuffix(host string) bool {
	h := normalizeDomain(host)
	if h == "" || net.ParseIP(h) != nil {
		return false
	}
	ps, _ := publicsuffix.PublicSuffix(h)
	return ps == h
}

// ValidateScopeEntries refuses scope entries whose wildcard host spans a
// public suffix: a leading-dot hostname suffix (".co.uk", ".github.io") or a
// URL glob with a wildcard host label over one.
func ValidateScopeEntries(hostnames, urlGlobs []string) error {
	for _, raw := range hostnames {
		h := normalizeDomain(scopeHost(raw))
		if !strings.HasPrefix(h, ".") {
			continue
		}
		base := strings.TrimPrefix(h, ".")
		if base == "" || net.ParseIP(base) != nil {
			continue
		}
		if IsPublicSuffix(base) {
			return fmt.Errorf("hostname %q is a wildcard across the public suffix %q; name a registrable domain instead", raw, base)
		}
	}
	for _, raw := range urlGlobs {
		base, wild := urlGlobWildcardBase(raw)
		if !wild {
			continue
		}
		if base == "" || IsPublicSuffix(base) {
			return fmt.Errorf("url_glob %q has a wildcard host at or above the public suffix; pin it to a registrable domain", raw)
		}
	}
	return nil
}

// ValidateBoundaries checks the scope's hostname suffixes and URL globs stay
// within registrable-domain boundaries, including its deny list.
func (s Scope) ValidateBoundaries() error {
	if err := ValidateScopeEntries(s.Hostnames, s.URLGlobs); err != nil {
		return err
	}
	if s.Deny != nil {
		if err := ValidateScopeEntries(s.Deny.Hostnames, s.Deny.URLGlobs); err != nil {
			return fmt.Errorf("deny: %w", err)
		}
	}
	return nil
}

// urlGlobWildcardBase returns the literal domain suffix after the last
// wildcard host label of a URL glob, and whether the glob has one. For
// "https://*.example.com/*" it returns ("example.com", true); for a glob
// whose wildcards are only in the path it returns ("", false).
func urlGlobWildcardBase(glob string) (base string, wild bool) {
	g := strings.TrimSpace(glob)
	scheme := strings.Index(g, "://")
	if scheme < 0 {
		return "", false
	}
	rest := g[scheme+3:]
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	if strings.HasPrefix(authority, "[") {
		return "", false
	}
	host := authority
	if i := strings.LastIndex(host, ":"); i >= 0 {
		host = host[:i]
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return "", false
	}
	labels := strings.Split(host, ".")
	last := -1
	for i, l := range labels {
		if strings.ContainsAny(l, `*?[\`) {
			last = i
		}
	}
	if last < 0 {
		return "", false
	}
	return strings.ToLower(strings.Join(labels[last+1:], ".")), true
}

// suffixWithinRegistrable reports whether a leading-dot suffix base covers
// host within the same registrable domain. A suffix at or above a public
// suffix (eTLD+1 empty) never matches.
func suffixWithinRegistrable(base, host string) bool {
	base = strings.TrimPrefix(normalizeDomain(base), ".")
	if base == "" || strings.Contains(base, "*") {
		return false
	}
	baseReg := RegistrableDomain(base)
	if baseReg == "" {
		return false
	}
	return RegistrableDomain(host) == baseReg
}

// AllowedDomains lists the cookie-domain boundaries the scope's allow-list
// covers: exact hosts, leading-dot suffix bases and URL-glob host bases.
// Deny entries are carve-outs and never widen this list.
func (s Scope) AllowedDomains() []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		h := strings.TrimPrefix(normalizeDomain(raw), ".")
		if h == "" || net.ParseIP(h) != nil || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	var walk func(Scope)
	walk = func(sc Scope) {
		for _, h := range sc.Hostnames {
			add(scopeHost(h))
		}
		for _, g := range sc.URLGlobs {
			if base, wild := urlGlobWildcardBase(g); wild {
				if base != "" && !IsPublicSuffix(base) {
					add(base)
				}
				continue
			}
			if host := globHost(strings.TrimSpace(g)); host != "" {
				add(host)
			}
		}
		if sc.authz != nil && sc.authz.Scope != nil {
			walk(sc.authz.Scope.Scope())
		}
		for _, inner := range sc.and {
			walk(inner)
		}
	}
	walk(s)
	return out
}

// RegistrableDomains lists the unique eTLD+1 domains of AllowedDomains.
func (s Scope) RegistrableDomains() []string {
	seen := map[string]bool{}
	var out []string
	for _, d := range s.AllowedDomains() {
		if r := RegistrableDomain(d); r != "" && !seen[r] {
			seen[r] = true
			out = append(out, r)
		}
	}
	return out
}
