package svcprint

import "testing"

func TestNormalize(t *testing.T) {
	for _, tc := range []struct {
		version, banner string
		want            Print
		ok              bool
	}{
		{"OpenSSH 9.6 (protocol 2.0)", "", Print{Product: "openssh", Version: "9.6"}, true},
		{"OpenSSH 9.2p1 Debian 2+deb12u3 (protocol 2.0)", "", Print{Product: "openssh", Version: "9.2p1", Distro: "debian"}, true},
		{"OpenSSH 8.9p1 Ubuntu 3ubuntu0.6 (Ubuntu Linux; protocol 2.0)", "", Print{Product: "openssh", Version: "8.9p1", Distro: "ubuntu"}, true},
		{"", "SSH-2.0-OpenSSH_9.6", Print{}, false},
		{"", "OpenSSH_9.6p1", Print{Product: "openssh", Version: "9.6p1"}, true},
		{"nginx 1.25", "", Print{Product: "nginx", Version: "1.25"}, true},
		{"nginx", "nginx/1.27.0", Print{Product: "nginx", Version: "1.27.0"}, true},
		{"Apache httpd 2.4.62 ((Debian))", "", Print{Product: "apache-httpd", Version: "2.4.62", Distro: "debian"}, true},
		{"Apache httpd 2.4.37 ((Red Hat Enterprise Linux))", "", Print{Product: "apache-httpd", Version: "2.4.37", Distro: "redhat"}, true},
		{"Apache Tomcat 9.0.80", "", Print{Product: "apache-tomcat", Version: "9.0.80"}, true},
		{"MySQL 5.5.5-10.11.6-MariaDB-0+deb12u1", "", Print{Product: "mariadb", Version: "10.11.6", Distro: "debian"}, true},
		{"MySQL 8.0.36-0ubuntu0.22.04.1", "", Print{Product: "mysql", Version: "8.0.36", Distro: "ubuntu"}, true},
		{"PostgreSQL DB 9.6.0 or later", "", Print{Product: "postgresql"}, true},
		{"PostgreSQL DB 16.2", "", Print{Product: "postgresql", Version: "16.2"}, true},
		{"Redis key-value store 7.4.8", "", Print{Product: "redis", Version: "7.4.8"}, true},
		{"ProFTPD 1.3.5e", "", Print{Product: "proftpd", Version: "1.3.5e"}, true},
		{"Dovecot imapd", "", Print{Product: "dovecot"}, true},
		{"Microsoft IIS httpd 10.0", "", Print{Product: "microsoft-iis", Version: "10.0"}, true},
		{"lighttpd 1.4.54 - 1.4.59", "", Print{Product: "lighttpd"}, true},
		{"Some Appliance httpd", "", Print{}, false},
		{"", "", Print{}, false},
	} {
		got, ok := Normalize(tc.version, tc.banner)
		if ok != tc.ok || got != tc.want {
			t.Errorf("Normalize(%q, %q) = %+v, %v; want %+v, %v", tc.version, tc.banner, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCanonical(t *testing.T) {
	for _, tc := range []struct{ vendor, name, want string }{
		{"F5", "NGINX", "nginx"},
		{"", "nginx", "nginx"},
		{"Apache Software Foundation", "Apache HTTP Server", "apache-httpd"},
		{"Apache Software Foundation", "HTTP Server", "apache-httpd"},
		{"IBM", "HTTP Server", ""},
		{"", "apache2", "apache-httpd"},
		{"", "tomcat9", "apache-tomcat"},
		{"", "postgresql-15", "postgresql"},
		{"", "bind9", "bind"},
		{"OpenBSD", "OpenSSH", "openssh"},
		{"", "openssh-portable", "openssh"},
		{"", "mariadb-server", "mariadb"},
		{"", "example.org/mod", ""},
		{"", "  ", ""},
	} {
		if got := Canonical(tc.vendor, tc.name); got != tc.want {
			t.Errorf("Canonical(%q, %q) = %q, want %q", tc.vendor, tc.name, got, tc.want)
		}
	}
	// Every product a banner names, an advisory can name too.
	for _, p := range products {
		if Canonical("", p.names[0]) != p.name {
			t.Errorf("%s's first alias %q does not name it", p.name, p.names[0])
		}
	}
}
