package sandbox

import "testing"

func TestTargetHostPort(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		target string
		host   string
		port   int
		isURL  bool
	}{
		{"https://App.Example.com/login", "app.example.com", 443, true},
		{"http://app.example.com", "app.example.com", 80, true},
		{"https://app.example.com:8443/x", "app.example.com", 8443, true},
		{"ftp://files.example.com/a", "files.example.com", 0, true},
		{"app.example.com:22", "app.example.com", 22, false},
		{"192.0.2.10:8080", "192.0.2.10", 8080, false},
		{"192.0.2.10", "192.0.2.10", 0, false},
		{"[2001:db8::1]:443", "2001:db8::1", 443, false},
		{"2001:db8::1", "2001:db8::1", 0, false},
		{"app.example.com:99999", "app.example.com", 0, false},
		{"--url='https://app.example.com/a'", "app.example.com", 443, true},
		{"  app.example.com  ", "app.example.com", 0, false},
		{"https://", "", 0, true},
		{"", "", 0, false},
		{"-v", "", 0, false},
	} {
		host, port, isURL := TargetHostPort(c.target)
		if host != c.host || port != c.port || isURL != c.isURL {
			t.Errorf("TargetHostPort(%q) = %q, %d, %v; want %q, %d, %v", c.target, host, port, isURL, c.host, c.port, c.isURL)
		}
	}
}
