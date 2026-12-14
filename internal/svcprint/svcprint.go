// Package svcprint names the software behind a discovered service the way
// advisories name it. A scanner reports "OpenSSH 9.6p1 Debian 3"; an
// advisory says vendor OpenBSD, product OpenSSH, or OSV package "openssh".
// Both come down to one canonical product, so a CVE can be matched to the
// service, and the scanner's text to an upstream version and, when it shows
// one, the distribution that built it.
package svcprint

import (
	"regexp"
	"slices"
	"strings"
)

// Print is what a service's banner says it runs.
type Print struct {
	// Product is the canonical product, as Canonical names it.
	Product string
	// Version is the upstream version the banner shows, or "".
	Version string
	// Distro is the distribution whose package it is (debian, ubuntu,
	// redhat), when the banner says so: its fixes may be backported under
	// the same upstream version.
	Distro string
}

type product struct {
	name string
	// banner matches the scanner's version text; its first group is the
	// version.
	banner *regexp.Regexp
	// names are what advisories call it, lower case: CVE 5 products and OSV
	// package names.
	names []string
}

// products is the alias table. Order matters where one banner prefix holds
// another product (MariaDB answers as MySQL).
var products = []product{
	{"mariadb", regexp.MustCompile(`(?i)^MySQL \S*?(\d+\.\d+\.\d+)-MariaDB`), []string{"mariadb", "mariadb server", "mariadb-server"}},
	{"mysql", regexp.MustCompile(`(?i)^MySQL (\S+)`), []string{"mysql", "mysql server", "mysql-server"}},
	{"nginx", regexp.MustCompile(`(?i)^nginx[ /](\S+)`), []string{"nginx", "nginx open source"}},
	{"apache-httpd", regexp.MustCompile(`(?i)^Apache httpd (\S+)`), []string{"apache http server", "httpd", "apache2", "apache httpd"}},
	{"apache-tomcat", regexp.MustCompile(`(?i)^Apache Tomcat(?:/Coyote JSP engine)? (\S+)`), []string{"apache tomcat", "tomcat"}},
	{"openssh", regexp.MustCompile(`(?i)^OpenSSH[ _](\S+)`), []string{"openssh", "openssh-portable"}},
	{"redis", regexp.MustCompile(`(?i)^Redis(?: key-value store)? (\S+)`), []string{"redis", "redis-server"}},
	{"postgresql", regexp.MustCompile(`(?i)^PostgreSQL(?: DB)? (\d\S*)`), []string{"postgresql"}},
	{"microsoft-iis", regexp.MustCompile(`(?i)^Microsoft IIS httpd (\S+)`), []string{"internet information services", "iis"}},
	{"lighttpd", regexp.MustCompile(`(?i)^lighttpd (\S+)`), []string{"lighttpd"}},
	{"vsftpd", regexp.MustCompile(`(?i)^vsftpd (\S+)`), []string{"vsftpd"}},
	{"proftpd", regexp.MustCompile(`(?i)^ProFTPD (\S+)`), []string{"proftpd"}},
	{"exim", regexp.MustCompile(`(?i)^Exim smtpd (\S+)`), []string{"exim"}},
	{"dovecot", regexp.MustCompile(`(?i)^Dovecot (?:imapd|pop3d)(?: (\d\S*))?`), []string{"dovecot"}},
	{"haproxy", regexp.MustCompile(`(?i)^HAProxy(?: http proxy)? (\S+)`), []string{"haproxy"}},
	{"squid", regexp.MustCompile(`(?i)^Squid http proxy (\S+)`), []string{"squid"}},
	{"samba", regexp.MustCompile(`(?i)^Samba smbd (\S+)`), []string{"samba"}},
	{"memcached", regexp.MustCompile(`(?i)^Memcached (\S+)`), []string{"memcached"}},
	{"mongodb", regexp.MustCompile(`(?i)^MongoDB (\S+)`), []string{"mongodb", "mongodb server"}},
	{"elasticsearch", regexp.MustCompile(`(?i)^Elasticsearch REST API (\S+)`), []string{"elasticsearch"}},
	{"bind", regexp.MustCompile(`(?i)^ISC BIND (\S+)`), []string{"bind", "bind 9"}},
	{"jetty", regexp.MustCompile(`(?i)^Jetty (\S+)`), []string{"jetty", "eclipse jetty"}},
}

var (
	// upstream is the leading upstream version of a version string.
	upstream = regexp.MustCompile(`^\d+(?:\.\d+)*[a-z]?\d*`)
	// distros are the marks a distribution's build leaves in a banner.
	distros = []struct {
		name string
		mark *regexp.Regexp
	}{
		{"ubuntu", regexp.MustCompile(`(?i)ubuntu`)},
		{"debian", regexp.MustCompile(`(?i)debian|\bdeb\d|\+deb`)},
		{"redhat", regexp.MustCompile(`(?i)red ?hat|\bel[6-9]\b|\.el[6-9]|centos|rocky|alma`)},
	}
	// packageSuffix is the version a distribution appends to a package name
	// ("postgresql-15", "tomcat9", "bind9").
	packageSuffix = regexp.MustCompile(`[-_]?\d+(?:\.\d+)*$`)
	// imprecise is a scanner's guess at a range of versions ("9.6.0 or
	// later", "2.4.1 - 2.4.9"), which names no one version.
	imprecise = regexp.MustCompile(`(?i)\bor later\b|\d - \d`)
)

// Normalize reads a service's version text, as the scanner reports it, and
// its banner. It reports false when no product in the table matches.
func Normalize(versionText, banner string) (Print, bool) {
	for _, text := range []string{versionText, banner} {
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		for _, p := range products {
			m := p.banner.FindStringSubmatch(text)
			if m == nil {
				continue
			}
			out := Print{Product: p.name}
			if len(m) > 1 && !imprecise.MatchString(text) {
				out.Version = upstream.FindString(m[1])
			}
			for _, d := range distros {
				if d.mark.MatchString(text) {
					out.Distro = d.name
					break
				}
			}
			return out, true
		}
	}
	return Print{}, false
}

// Canonical is the canonical product an advisory names, from its product
// (or package) name and vendor, or "" when the table does not know it.
func Canonical(vendor, name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	if n == "" {
		return ""
	}
	// Many vendors call a product "HTTP Server"; only Apache's is httpd.
	if n == "http server" {
		if strings.EqualFold(strings.TrimSpace(vendor), "apache software foundation") {
			return "apache-httpd"
		}
		return ""
	}
	for _, candidate := range []string{n, packageSuffix.ReplaceAllString(n, "")} {
		for _, p := range products {
			if slices.Contains(p.names, candidate) {
				return p.name
			}
		}
	}
	return ""
}
