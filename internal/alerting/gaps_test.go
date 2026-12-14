package alerting

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

func TestFailedDeliveryReleasesTheCooldown(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	d := testDispatcher(t, Config{Cooldown: time.Hour})
	d.webhooks = []pgdb.AlertWebhook{{ID: "1", URL: srv.URL, Format: "generic", Enabled: true}}
	ev := events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap"}

	waitFor := func(n int32) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for calls.Load() < n && time.Now().Before(deadline) {
			time.Sleep(10 * time.Millisecond)
		}
		if calls.Load() < n {
			t.Fatalf("deliveries = %d, want %d", calls.Load(), n)
		}
	}
	cooling := func() bool {
		d.cdMu.Lock()
		defer d.cdMu.Unlock()
		return len(d.cooldown) > 0
	}

	d.handle(ev)
	waitFor(1)
	deadline := time.Now().Add(2 * time.Second)
	for cooling() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cooling() {
		t.Fatal("a failed delivery left its cooldown running")
	}

	d.handle(ev) // the retry is delivered and, succeeding, starts the window
	waitFor(2)
	time.Sleep(50 * time.Millisecond)
	if !cooling() {
		t.Fatal("a successful delivery did not start the cooldown")
	}
	d.handle(ev)
	time.Sleep(200 * time.Millisecond)
	if n := calls.Load(); n != 2 {
		t.Errorf("deliveries = %d, want 2: the third event is inside the window", n)
	}
}

func TestReloadsApplyInStartOrder(t *testing.T) {
	d := testDispatcher(t, Config{})
	older, newer := d.startReload(), d.startReload()
	d.applyReload(newer, []pgdb.AlertWebhook{{ID: "new"}})
	d.applyReload(older, []pgdb.AlertWebhook{{ID: "stale"}})
	if len(d.webhooks) != 1 || d.webhooks[0].ID != "new" {
		t.Errorf("webhooks = %+v: a slower, older reload overwrote a newer one", d.webhooks)
	}
	d.applyReload(d.startReload(), nil)
	if len(d.webhooks) != 0 {
		t.Error("a later reload was not applied")
	}
}

func TestSyslogURLWithoutHost(t *testing.T) {
	for _, u := range []string{"syslog+tcp://", "syslog://:514", "syslog+tls:///path"} {
		if got := sendSyslog(nil, u, "x", time.Second, nil); got != "error: syslog URL has no host" {
			t.Errorf("sendSyslog(%q) = %q, want a no-host error", u, got)
		}
	}
}

func TestValidateTargetURL(t *testing.T) {
	ok := []string{"https://hooks.example.com/x", "http://192.0.2.5:8080/hook", "syslog://collector.example.com",
		"syslog+tcp://192.0.2.9:6514", "SYSLOG+TLS://[2001:db8::1]"}
	for _, u := range ok {
		if err := ValidateTargetURL(u); err != nil {
			t.Errorf("ValidateTargetURL(%q) = %v", u, err)
		}
	}
	bad := map[string]string{
		"syslog+tcp://":          "no host",
		"https:///path":          "no host",
		"hooks.example.com/x":    "unsupported scheme",
		"ftp://example.com/drop": "unsupported scheme",
		"https://%zz":            "invalid URL",
	}
	for u, want := range bad {
		if err := ValidateTargetURL(u); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("ValidateTargetURL(%q) = %v, want %q", u, err, want)
		}
	}
}

func TestAnomalySummaryWithoutPayload(t *testing.T) {
	_, summary := describe(KindAnomalyDetected, "high", events.ActivityEvent{Title: "burst of refused calls"})
	if summary == "anomaly: " || !strings.Contains(summary, "burst of refused calls") {
		t.Errorf("summary = %q, want the anomaly named", summary)
	}
	if al := TestAlert(); strings.Contains(al.Summary+al.Title+al.Event.Payload["reason"].(string), "an tester") {
		t.Error("test alert text still says an tester-harness")
	}
}
