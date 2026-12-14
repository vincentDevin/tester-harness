package main

import "testing"

func TestAllowList(t *testing.T) {
	a := newAllowList([]string{"app.example.org", ".cdn.example.org", "198.51.100.0/24", "2001:db8::1", " ", "bad/cidr", "[2001:db8::2]"})
	for raw, want := range map[string]bool{
		"https://app.example.org/login":      true,
		"http://APP.example.org:8080/x":      true,
		"wss://app.example.org/socket":       true,
		"https://img.cdn.example.org/a.png":  true,
		"https://cdn.example.org/a.png":      false, // a suffix names subdomains only
		"https://evilapp.example.org/":       false,
		"https://example.org/":               false,
		"https://analytics.example.net/t.js": false,
		"http://198.51.100.7/":               true,
		"http://198.51.101.7/":               false,
		"http://[2001:db8::1]:8443/":         true,
		"http://[2001:db8::2]/":              true,
		"http://[2001:db8::3]/":              false,
		"data:image/png;base64,AAAA":         true,
		"blob:https://app.example.org/1234":  true,
		"about:blank":                        true,
		"file:///etc/passwd":                 false,
		"ftp://app.example.org/x":            false,
		"chrome://settings":                  false,
		"https:///no-host":                   false,
		"http://app.example.org\x7f/":        false,
	} {
		if got := a.allows(raw); got != want {
			t.Errorf("allows(%q) = %v, want %v", raw, got, want)
		}
	}
	if got := hostOf("https://Tracker.Example.net/p?x=1"); got != "tracker.example.net" {
		t.Errorf("hostOf = %q", got)
	}
	if got := hostOf("not a url \x7f"); got != "not a url \x7f" {
		t.Errorf("hostOf an unparsable request = %q", got)
	}
}
