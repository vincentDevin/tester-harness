package sandbox

import (
	"strconv"
	"strings"
)

// TargetHost is the host a target names, read the way the scope check reads
// it: a URL's host, or a host[:port], lower-cased. isURL reports a URL; host
// is "" when it names none.
func TargetHost(target string) (host string, isURL bool) {
	t := unwrapArg(target)
	if t == "" {
		return "", false
	}
	h, _, isURL := extractHost(t)
	return strings.ToLower(strings.Trim(h, "[]")), isURL
}

// TargetHostPort is TargetHost with the port the target names: its own, or a
// URL's default for http (80) and https (443); 0 when it names none.
func TargetHostPort(target string) (host string, port int, isURL bool) {
	t := unwrapArg(target)
	h, p, isURL := extractHost(t)
	if host = strings.ToLower(strings.Trim(h, "[]")); host == "" {
		return "", 0, isURL
	}
	if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
		return host, n, isURL
	}
	if isURL {
		scheme, _, _ := strings.Cut(t, "://")
		port = map[string]int{"http": 80, "https": 443}[strings.ToLower(scheme)]
	}
	return host, port, isURL
}

// URLGlobMatches reports whether rawURL matches a scope url_glob.
func URLGlobMatches(glob, rawURL string) bool { return urlMatches(rawURL, []string{glob}) }

// InvalidCIDR is the first entry that is neither a CIDR nor an IP; "" when
// all are valid.
func InvalidCIDR(entries []string) string {
	_, bad := parseCIDRs(entries)
	return bad
}
