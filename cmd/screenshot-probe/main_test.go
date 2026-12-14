package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	o, chrome, err := parse([]string{"-url", "https://app.example.org/login", "-allow", ".cdn.example.org, 198.51.100.0/24",
		"-width", "1440", "-height", "900", "-full-page", "-wait-ms", "250", "-chrome", "/usr/bin/chromium"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if o.url != "https://app.example.org/login" || o.width != 1440 || o.height != 900 || !o.fullPage || o.wait != 250*time.Millisecond || chrome != "/usr/bin/chromium" {
		t.Errorf("options = %+v, chrome %q", o, chrome)
	}
	for raw, want := range map[string]bool{
		"https://app.example.org/x": true, "https://a.cdn.example.org/x": true, "http://198.51.100.9/": true, "https://other.example.org/": false,
	} {
		if o.allow.allows(raw) != want {
			t.Errorf("the page's allow-list on %q: want %v", raw, want)
		}
	}
	d, _, err := parse([]string{"-url", "http://192.0.2.1/"}, &bytes.Buffer{})
	if err != nil || d.width != 1280 || d.height != 800 || d.fullPage || d.wait != time.Second || !d.allow.allows("http://192.0.2.1/x") {
		t.Errorf("defaults = %+v, %v", d, err)
	}
}

func TestRunRefusesArguments(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"-url", "app.example.org"},
		{"-url", "file:///etc/passwd"},
		{"-url", "javascript:alert(1)"},
		{"-url", "https://app.example.org", "-width", "319"},
		{"-url", "https://app.example.org", "-width", "3841"},
		{"-url", "https://app.example.org", "-height", "0"},
		{"-url", "https://app.example.org", "-height", "8193"},
		{"-url", "https://app.example.org", "-wait-ms", "15001"},
		{"-url", "https://app.example.org", "-wait-ms", "-1"},
		{"-url", "https://app.example.org", "extra"},
		{"-no-such-flag"},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), args, &stdout, &stderr); code != 2 || stdout.Len() != 0 {
			t.Errorf("run(%q) = %d with %d bytes out, want 2 and nothing", args, code, stdout.Len())
		}
		if !strings.Contains(stderr.String(), "screenshot-probe") && !strings.Contains(stderr.String(), "flag") {
			t.Errorf("run(%q) said %q", args, stderr.String())
		}
	}
}

// A browser that cannot start is a failed capture, never a partial PNG.
func TestRunWithoutABrowser(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-url", "http://192.0.2.1/", "-chrome", "/nonexistent/chromium"}, &stdout, &stderr)
	if code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), "screenshot-probe:") {
		t.Errorf("run = %d, %d bytes, %q", code, stdout.Len(), stderr.String())
	}
}
