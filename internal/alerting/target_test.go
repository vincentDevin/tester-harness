package alerting

import (
	"encoding/json"
	"maps"
	"strings"
	"testing"
)

func TestValidateTarget(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		url, format, want, err string
	}{
		{"https://hooks.example.com/a", "", FormatGeneric, ""},
		{"https://hooks.example.com/a", " JSON ", FormatGeneric, ""},
		{"https://hooks.example.com/a", "generic", FormatGeneric, ""},
		{"https://discord.example.com/api/webhooks/1/x", "Discord", FormatDiscord, ""},
		{"syslog+tls://192.0.2.5:6514", "cef", FormatCEFName, ""},
		{"syslog+udp://192.0.2.5:514", "generic", FormatGeneric, ""},
		{"https://siem.example.com/cef", "cef", FormatCEFName, ""},
		{"syslog+udp://192.0.2.5:514", "syslog", "", "syslog is a transport"},
		{"https://hooks.example.com/a", "xml", "", "unsupported format"},
		{"syslog+tcp://192.0.2.5:601", "discord", "", "needs the chat service's https URL"},
		{"https://hooks.slack.example.com/services/T0/B0/x", "Slack", FormatSlack, ""},
		{"https://api.telegram.example.com", "telegram", FormatTelegram, ""},
		{"syslog+udp://192.0.2.5:514", "slack", "", "needs the chat service's https URL"},
		{"syslog+udp://192.0.2.5:514", "telegram", "", "needs the chat service's https URL"},
		{"udp://192.0.2.5:514", "generic", "", "unsupported scheme"},
		{"https:///nohost", "generic", "", "no host"},
	} {
		got, err := ValidateTarget(c.url, c.format)
		if c.err == "" {
			if err != nil || got != c.want {
				t.Errorf("ValidateTarget(%q, %q) = %q, %v; want %q", c.url, c.format, got, err, c.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("ValidateTarget(%q, %q) error = %v, want it to mention %q", c.url, c.format, err, c.err)
		}
	}
}

func TestMaskURL(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"https://hooks.example.com/services/T0SECRET/B0SECRET/xoxSECRETTOKEN": "https://hooks.example.com/…",
		"https://user:pw@hooks.example.com/x":                                 "https://hooks.example.com/…",
		"https://siem.example.com":                                            "https://siem.example.com",
		"https://siem.example.com/?token=abc":                                 "https://siem.example.com/…",
		"syslog+udp://192.0.2.5:514":                                          "syslog+udp://192.0.2.5:514",
		"not a url":                                                           "[redacted]",
		"":                                                                    "[redacted]",
	} {
		if got := MaskURL(in); got != want {
			t.Errorf("MaskURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestURLDigest(t *testing.T) {
	t.Parallel()
	a := URLDigest("https://hooks.example.com/a")
	if len(a) != 64 || URLDigest(" https://hooks.example.com/a ") != a || URLDigest("https://hooks.example.com/b") == a {
		t.Errorf("URLDigest must be the SHA-256 of the trimmed URL, got %q", a)
	}
}

func TestValidateOptions(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		format string
		opts   map[string]any
		want   map[string]any
		err    string
	}{
		{FormatGeneric, nil, map[string]any{}, ""},
		{FormatGeneric, map[string]any{"min_priority": " Attend "}, map[string]any{"min_priority": "attend"}, ""},
		{FormatTelegram, map[string]any{"chat_id": -1001234567890.0}, map[string]any{"chat_id": "-1001234567890"}, ""},
		{FormatTelegram, map[string]any{"chat_id": " @security "}, map[string]any{"chat_id": "@security"}, ""},
		{FormatTelegram, map[string]any{"chat_id": json.Number("42"), "min_priority": "act"}, map[string]any{"chat_id": "42", "min_priority": "act"}, ""},
		{FormatTelegram, nil, nil, "needs the chat_id"},
		{FormatTelegram, map[string]any{"chat_id": " "}, nil, "cannot be empty"},
		{FormatTelegram, map[string]any{"chat_id": true}, nil, "cannot be empty"},
		{FormatSlack, map[string]any{"chat_id": "1"}, nil, "a telegram target's chat"},
		{FormatGeneric, map[string]any{"min_priority": "urgent"}, nil, "act, attend or track"},
		{FormatGeneric, map[string]any{"recipients": "a@example.com"}, nil, "unknown option"},
	} {
		got, err := ValidateOptions("https://hooks.example.com/a", c.format, c.opts)
		if c.err == "" {
			if err != nil || !maps.Equal(got, c.want) {
				t.Errorf("ValidateOptions(%s, %v) = %v, %v; want %v", c.format, c.opts, got, err, c.want)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.err) {
			t.Errorf("ValidateOptions(%s, %v) error = %v, want it to mention %q", c.format, c.opts, err, c.err)
		}
	}
}

func TestAgentMayPropose(t *testing.T) {
	t.Parallel()
	for _, f := range AgentFormats {
		if why := AgentMayPropose("https://hooks.example.com/a", f); why != "" {
			t.Errorf("an agent may not propose %s: %s", f, why)
		}
	}
	if why := AgentMayPropose("https://api.telegram.example.com", FormatTelegram); !strings.Contains(why, "only an operator") {
		t.Errorf("AgentMayPropose(telegram) = %q", why)
	}
	if why := AgentMayPropose("smtps://mail.example.com", FormatGeneric); !strings.Contains(why, "an email target") {
		t.Errorf("AgentMayPropose(smtps) = %q", why)
	}
}
