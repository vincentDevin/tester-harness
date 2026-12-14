package postgres

import (
	"context"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/testkit/pgtest"
)

// Migration 0059 rewrites the targets stored before formats were enforced to
// the behaviour they always had, then enforces the list. It is replayed here
// over rows the constraint would now refuse.
func TestAlertTargetFormatsMigration(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(ctx, `ALTER TABLE harness.alert_webhooks DROP CONSTRAINT alert_webhooks_format_check`); err != nil {
		t.Fatal(err)
	}
	seed := []struct{ id, url, format string }{
		{"json", "https://hooks.example.com/a", "json"},
		{"empty", "https://hooks.example.com/b", ""},
		{"syslog", "udp://192.0.2.5:514", "syslog"},
		{"tcp", " tcp://192.0.2.6:601", "json"},
		{"cef", "syslog+tls://192.0.2.7:6514", " CEF "},
		{"discord", "https://discord.example.com/x", "Discord"},
		{"other", "https://hooks.example.com/c", "xml"},
		{"kept", "https://hooks.example.com/d", "generic"},
	}
	for _, r := range seed {
		if _, err := pool.Exec(ctx, `INSERT INTO harness.alert_webhooks (id, name, url, format) VALUES ($1, $1, $2, $3)`, r.id, r.url, r.format); err != nil {
			t.Fatal(err)
		}
	}
	body, err := migrationsFS.ReadFile("migrations/0059_alert_target_formats.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(body)); err != nil {
		t.Fatalf("replay 0059: %v", err)
	}

	want := map[string][2]string{
		"json":    {"https://hooks.example.com/a", "generic"},
		"empty":   {"https://hooks.example.com/b", "generic"},
		"syslog":  {"syslog+udp://192.0.2.5:514", "generic"},
		"tcp":     {"syslog+tcp://192.0.2.6:601", "generic"},
		"cef":     {"syslog+tls://192.0.2.7:6514", "cef"},
		"discord": {"https://discord.example.com/x", "discord"},
		"other":   {"https://hooks.example.com/c", "generic"},
		"kept":    {"https://hooks.example.com/d", "generic"},
	}
	store := NewAlertWebhooks(pool)
	for id, w := range want {
		h, err := store.Get(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if h.URL != w[0] || h.Format != w[1] {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", id, h.URL, h.Format, w[0], w[1])
		}
	}
	if _, err := store.Create(ctx, "bad", AlertWebhookInput{Name: "bad", URL: "https://hooks.example.com/e", Format: "json"}); err == nil {
		t.Error("the constraint must refuse a format outside the list")
	}

	if ok, err := store.SetEnabled(ctx, "kept", false); err != nil || !ok {
		t.Fatalf("SetEnabled = %v %v", ok, err)
	}
	if h, _ := store.Get(ctx, "kept"); h.Enabled {
		t.Error("SetEnabled(false) left the target enabled")
	}
	if ok, err := store.SetEnabled(ctx, "missing", true); err != nil || ok {
		t.Errorf("SetEnabled on a missing target = %v %v", ok, err)
	}
}
