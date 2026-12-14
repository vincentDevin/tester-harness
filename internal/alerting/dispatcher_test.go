package alerting

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"

	"go.uber.org/zap"
)

func testDispatcher(t *testing.T, cfg Config) *Dispatcher {
	t.Helper()
	d := NewDispatcher(nil, nil, cfg, zap.NewNop())
	return d
}

// recvServer returns an httptest server that pushes each received body to a chan.
func recvServer(t *testing.T) (*httptest.Server, chan []byte) {
	t.Helper()
	got := make(chan []byte, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- b
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, got
}

func TestClassifyAndDeliverWithCooldown(t *testing.T) {
	srv, got := recvServer(t)
	d := testDispatcher(t, Config{Cooldown: time.Hour})
	d.webhooks = []pgdb.AlertWebhook{{ID: "1", URL: srv.URL, Format: "generic", Enabled: true, MinSeverity: "high"}}

	ev := events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap", Payload: map[string]any{"reason": "out of scope"}}
	d.handle(ev)

	select {
	case body := <-got:
		if !contains(body, "scope_violation") {
			t.Errorf("payload missing kind: %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected a delivery")
	}

	// Same event within the cooldown window ⇒ suppressed.
	d.handle(ev)
	select {
	case <-got:
		t.Fatal("second event within cooldown should be suppressed")
	case <-time.After(300 * time.Millisecond):
	}
}

func TestSeverityGate(t *testing.T) {
	srv, got := recvServer(t)
	d := testDispatcher(t, Config{Cooldown: time.Hour})
	d.webhooks = []pgdb.AlertWebhook{{ID: "1", URL: srv.URL, Format: "generic", Enabled: true, MinSeverity: "critical"}}

	// A "high" finding does not meet a "critical" floor.
	d.handle(events.ActivityEvent{Type: events.TypeVulnerabilityRecorded, Severity: "high", Title: "xss"})
	select {
	case <-got:
		t.Fatal("high finding should not pass a critical min_severity")
	case <-time.After(300 * time.Millisecond):
	}

	// A "critical" finding does.
	d.handle(events.ActivityEvent{Type: events.TypeVulnerabilityRecorded, Severity: "critical", Title: "rce"})
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("critical finding should pass the gate")
	}
}

func TestEventTypeFilter(t *testing.T) {
	srv, got := recvServer(t)
	d := testDispatcher(t, Config{Cooldown: time.Hour})
	d.webhooks = []pgdb.AlertWebhook{{ID: "1", URL: srv.URL, Format: "generic", Enabled: true, MinSeverity: "high", EventTypes: []string{"auth_failed"}}}

	// Not in the webhook's event_types ⇒ ignored.
	d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap"})
	select {
	case <-got:
		t.Fatal("scope_violation not in event_types should be skipped")
	case <-time.After(300 * time.Millisecond):
	}

	// In the list ⇒ delivered.
	d.handle(events.ActivityEvent{Type: events.TypeAuthFailed, Payload: map[string]any{"remote_addr": "1.2.3.4"}})
	select {
	case <-got:
	case <-time.After(2 * time.Second):
		t.Fatal("auth_failed should be delivered")
	}
}

func TestFailedToolSpike(t *testing.T) {
	srv, got := recvServer(t)
	d := testDispatcher(t, Config{Cooldown: time.Hour, FailedToolWindow: time.Minute, FailedToolThreshold: 3})
	d.webhooks = []pgdb.AlertWebhook{{ID: "1", URL: srv.URL, Format: "generic", Enabled: true, MinSeverity: "high"}}

	fail := events.ActivityEvent{Type: events.TypeToolCall, Status: events.StatusFailed, ToolName: "sqlmap"}
	d.handle(fail) // 1
	d.handle(fail) // 2 — below threshold, no spike yet
	select {
	case <-got:
		t.Fatal("no spike before the threshold")
	case <-time.After(200 * time.Millisecond):
	}
	d.handle(fail) // 3 — trips the spike
	select {
	case body := <-got:
		if !contains(body, "failed_tool_spike") {
			t.Errorf("expected failed_tool_spike payload: %s", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected a spike delivery at the threshold")
	}
}

func TestBuildPayloadHMAC(t *testing.T) {
	al := buildAlert(KindScopeViolation, "high", events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap"})

	// Generic + secret ⇒ a verifiable HMAC signature.
	body, sig := buildPayload(pgdb.AlertWebhook{Format: "generic", Secret: "s3cr3t"}, al)
	mac := hmac.New(sha256.New, []byte("s3cr3t"))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig != want {
		t.Errorf("hmac mismatch: got %s want %s", sig, want)
	}
	var generic map[string]any
	if err := json.Unmarshal(body, &generic); err != nil {
		t.Fatalf("generic payload not JSON: %v", err)
	}
	if generic["platform"] != "tester-harness" || generic["kind"] != "scope_violation" {
		t.Errorf("generic payload shape wrong: %v", generic)
	}

	// No secret ⇒ no signature.
	if _, sig2 := buildPayload(pgdb.AlertWebhook{Format: "generic"}, al); sig2 != "" {
		t.Error("no secret should yield no signature")
	}

	// Discord ⇒ embeds, no signature.
	dbody, dsig := buildPayload(pgdb.AlertWebhook{Format: "discord"}, al)
	if dsig != "" {
		t.Error("discord should not be HMAC-signed")
	}
	if !contains(dbody, "embeds") {
		t.Errorf("discord payload missing embeds: %s", dbody)
	}
}

func contains(b []byte, sub string) bool { return strings.Contains(string(b), sub) }

// TestAnomalyOptIn proves anomaly_detected is opt-in only: a webhook with empty
// event_types (the "all high-value defaults" set) does NOT receive it, while it
// still receives the other default kinds; an explicit list does receive it.
func TestAnomalyOptIn(t *testing.T) {
	allDefaults := pgdb.AlertWebhook{EventTypes: nil}
	if matchesType(allDefaults, KindAnomalyDetected) {
		t.Error("empty event_types must NOT match anomaly_detected (opt-in only)")
	}
	if !matchesType(allDefaults, KindScopeViolation) {
		t.Error("empty event_types should still match scope_violation")
	}

	optIn := pgdb.AlertWebhook{EventTypes: []string{"anomaly_detected"}}
	if !matchesType(optIn, KindAnomalyDetected) {
		t.Error("explicit event_types must match anomaly_detected")
	}
	if matchesType(optIn, KindScopeViolation) {
		t.Error("explicit list should not match unlisted kinds")
	}
}

// hookServer is an httptest webhook that counts deliveries and forwards bodies.
type hookServer struct {
	*httptest.Server
	hits atomic.Int64
	got  chan []byte
}

func newHookServer(t *testing.T, status int) *hookServer {
	t.Helper()
	hs := &hookServer{got: make(chan []byte, 64)}
	hs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		hs.hits.Add(1)
		select {
		case hs.got <- b:
		default:
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(hs.Close)
	return hs
}

func waitBody(t *testing.T, ch <-chan []byte, what string) []byte {
	t.Helper()
	select {
	case b := <-ch:
		return b
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		return nil
	}
}

// hungServer never answers. It drains the body first: the server only notices
// the client hanging up (cancelling r.Context) once the body is consumed.
func hungServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(srv.Close)
	return srv
}

// eventually polls cond until it holds or a 5s deadline passes.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		<-tick.C
	}
}

// startRun runs fn in a goroutine; the returned stop cancels it and waits.
func startRun(t *testing.T, fn func(context.Context)) (stop func()) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn(ctx)
	}()
	var once sync.Once
	stop = func() {
		once.Do(func() {
			cancel()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Error("Run did not return after cancel")
			}
		})
	}
	t.Cleanup(stop)
	return stop
}

func TestConfigWithDefaults(t *testing.T) {
	t.Parallel()
	want := Config{
		Cooldown:            5 * time.Minute,
		FailedToolWindow:    5 * time.Minute,
		FailedToolThreshold: 5,
		HTTPTimeout:         5 * time.Second,
		ReloadInterval:      30 * time.Second,
	}
	if got := (Config{}).withDefaults(); got != want {
		t.Errorf("zero config defaults = %+v, want %+v", got, want)
	}
	custom := Config{
		Cooldown:            time.Second,
		FailedToolWindow:    2 * time.Second,
		FailedToolThreshold: 2,
		HTTPTimeout:         3 * time.Second,
		ReloadInterval:      4 * time.Second,
	}
	if got := custom.withDefaults(); got != custom {
		t.Errorf("explicit config changed: %+v, want %+v", got, custom)
	}
}

func TestNewDispatcherDefaults(t *testing.T) {
	t.Parallel()
	d := NewDispatcher(nil, nil, Config{}, nil)
	if d.logger == nil {
		t.Error("nil logger was not replaced")
	}
	c, err := d.clientFor(pgdb.AlertWebhook{URL: "https://hooks.example.com/x"})
	if err != nil || c.Timeout != 5*time.Second {
		t.Fatalf("client = %v, %v; want the 5s default", c, err)
	}
	if again, _ := d.clientFor(pgdb.AlertWebhook{URL: "https://hooks.example.com/x"}); again != c {
		t.Error("a target's client must be reused")
	}
	ca, _ := throwawayCA(t)
	if pinned, err := d.clientFor(pgdb.AlertWebhook{URL: "https://hooks.example.com/x", Options: map[string]any{OptionTLSCA: ca}}); err != nil || pinned == c {
		t.Errorf("a target with its own CA shared the system-roots client: %v", err)
	}
	d.applyReload(d.startReload(), nil)
	if fresh, _ := d.clientFor(pgdb.AlertWebhook{URL: "https://hooks.example.com/x"}); fresh == c {
		t.Error("a reload must drop the clients made for the old targets")
	}
	if _, err := d.clientFor(pgdb.AlertWebhook{URL: "ftp://files.example.com/"}); err == nil {
		t.Error("a target that is not http(s) cannot get a delivery client")
	}
}

func TestDispatcherNilGuards(t *testing.T) {
	t.Parallel()
	var nilD *Dispatcher
	nilD.Run(context.Background())
	nilD.Reload()

	bus := newChanBus()
	d := NewDispatcher(bus, nil, Config{}, nil)
	d.Run(context.Background()) // nil store: returns without subscribing
	d.Reload()
	d.recordStatus("wh-1", "200")
	if bus.subscribed.Load() {
		t.Error("Run subscribed without a store")
	}
	if d.webhooks != nil {
		t.Errorf("reload without a store populated the cache: %v", d.webhooks)
	}
}

func TestClassify(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		ev       events.ActivityEvent
		kind     string
		severity string
		ok       bool
	}{
		{"finding keeps severity", events.ActivityEvent{Type: events.TypeVulnerabilityRecorded, Severity: "critical"}, KindVulnerability, "critical", true},
		{"finding defaults to info", events.ActivityEvent{Type: events.TypeVulnerabilityRecorded}, KindVulnerability, "info", true},
		{"scope violation", events.ActivityEvent{Type: events.TypeScopeViolation}, KindScopeViolation, "high", true},
		{"detection regressed", events.ActivityEvent{Type: events.TypeDetectionRegressed}, KindDetectionRegressed, "high", true},
		{"acl violation", events.ActivityEvent{Type: events.TypeToolACLViolation}, KindToolACLViolation, "high", true},
		{"auth failed", events.ActivityEvent{Type: events.TypeAuthFailed}, KindAuthFailed, "high", true},
		{"anomaly keeps severity", events.ActivityEvent{Type: events.TypeAnomalyDetected, Severity: "medium"}, KindAnomalyDetected, "medium", true},
		{"anomaly blank severity", events.ActivityEvent{Type: events.TypeAnomalyDetected, Severity: "  "}, KindAnomalyDetected, "info", true},
		{"exploit attempted", events.ActivityEvent{Type: events.TypeExploitAttempted}, KindExploitAttempted, "info", true},
		{"proof validated", events.ActivityEvent{Type: events.TypeProofValidated}, KindProofValidated, "info", true},
		{"payload generated", events.ActivityEvent{Type: events.TypePayloadGenerated}, KindPayloadGenerated, "info", true},
		{"completed tool call", events.ActivityEvent{Type: events.TypeToolCall, Status: events.StatusCompleted, ToolName: "nmap"}, "", "", false},
		{"one failed tool call", events.ActivityEvent{Type: events.TypeToolCall, Status: events.StatusFailed, ToolName: "nmap"}, "", "", false},
		{"failed call without tool", events.ActivityEvent{Type: events.TypeToolCall, Status: events.StatusFailed}, "", "", false},
		{"unrelated type", events.ActivityEvent{Type: events.TypeObjectiveAdded}, "", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			d := testDispatcher(t, Config{})
			kind, sev, ok := d.classify(tc.ev)
			if kind != tc.kind || sev != tc.severity || ok != tc.ok {
				t.Errorf("classify = (%q, %q, %v), want (%q, %q, %v)", kind, sev, ok, tc.kind, tc.severity, tc.ok)
			}
		})
	}
}

func TestDescribe(t *testing.T) {
	t.Parallel()
	scoped := map[string]any{"reason": "out of scope", "remote_addr": "192.0.2.10", "anomaly": "rate_spike"}
	for _, tc := range []struct {
		name, kind, severity string
		ev                   events.ActivityEvent
		title, summary       string
	}{
		{"untitled finding", KindVulnerability, "high", events.ActivityEvent{},
			"[HIGH] Finding: finding", "high-severity finding recorded"},
		{"finding in engagement", KindVulnerability, "critical", events.ActivityEvent{Title: "xss", EngagementID: 7},
			"[CRITICAL] Finding: xss", "critical-severity finding recorded (engagement 7)"},
		{"scope violation", KindScopeViolation, "high", events.ActivityEvent{ToolName: "nmap", EngagementID: 7, Payload: scoped},
			"[scope_violation] nmap", "out-of-scope tool call rejected: out of scope (engagement 7)"},
		{"scope violation bare", KindScopeViolation, "high", events.ActivityEvent{ToolName: "nmap"},
			"[scope_violation] nmap", "out-of-scope tool call rejected"},
		{"acl violation", KindToolACLViolation, "high", events.ActivityEvent{ToolName: "nmap", Payload: scoped},
			"[tool_acl_violation] nmap", "tool call rejected by the connection's role ACL: out of scope"},
		{"auth failed", KindAuthFailed, "high", events.ActivityEvent{Payload: scoped},
			"[auth_failed]", "rejected inbound MCP credential from 192.0.2.10"},
		{"failed tool spike", KindFailedToolSpike, "high", events.ActivityEvent{ToolName: "sqlmap"},
			"[failed_tool_spike] sqlmap", "repeated failures for tool sqlmap"},
		{"untitled anomaly", KindAnomalyDetected, "high", events.ActivityEvent{Payload: scoped},
			"[anomaly] anomaly detected", "anomaly: rate_spike"},
		{"titled anomaly", KindAnomalyDetected, "high", events.ActivityEvent{Title: "Rate spike: nmap", EngagementID: 2, Payload: scoped},
			"[anomaly] Rate spike: nmap", "anomaly: rate_spike (engagement 2)"},
		{"stream kind", KindExploitAttempted, "info", events.ActivityEvent{Title: "attempt"},
			"[exploit_attempted]", "attempt"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			title, summary := describe(tc.kind, tc.severity, tc.ev)
			if title != tc.title || summary != tc.summary {
				t.Errorf("describe = (%q, %q), want (%q, %q)", title, summary, tc.title, tc.summary)
			}
		})
	}
}

func TestTestAlert(t *testing.T) {
	t.Parallel()
	al := TestAlert()
	if al.Kind != KindScopeViolation || al.Severity != "high" || al.Title != "[scope_violation] nmap" {
		t.Errorf("unexpected test alert: %+v", al)
	}
	if !strings.HasPrefix(al.Summary, "out-of-scope tool call rejected: ") {
		t.Errorf("test alert summary = %q", al.Summary)
	}
}

func TestDiscordPayloadFields(t *testing.T) {
	t.Parallel()
	al := buildAlert(KindScopeViolation, "high", events.ActivityEvent{ToolName: "nmap", EngagementID: 7})
	p := discordPayload(al, pgdb.AlertWebhook{})
	if p["username"] != "tester-harness" {
		t.Errorf("default username = %v", p["username"])
	}
	if _, ok := p["avatar_url"]; ok {
		t.Error("avatar_url set without a configured avatar")
	}
	embed := p["embeds"].([]map[string]any)[0]
	if embed["color"] != 0xE74C3C {
		t.Errorf("color = %v, want the high colour", embed["color"])
	}
	fields := embed["fields"].([]map[string]any)
	var names []string
	for _, f := range fields {
		names = append(names, f["name"].(string))
	}
	if strings.Join(names, ",") != "Severity,Kind,Tool,Engagement" {
		t.Errorf("fields = %v", names)
	}
	if fields[3]["value"] != "7" {
		t.Errorf("engagement field = %v", fields[3]["value"])
	}

	bare := discordPayload(buildAlert(KindAuthFailed, "high", events.ActivityEvent{}), pgdb.AlertWebhook{})
	if n := len(bare["embeds"].([]map[string]any)[0]["fields"].([]map[string]any)); n != 2 {
		t.Errorf("tool-less, engagement-less alert has %d fields, want 2", n)
	}
}

func TestDiscordColor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		severity string
		want     int
	}{
		{"critical", 0x992D22}, {"HIGH", 0xE74C3C}, {"medium", 0xE67E22},
		{"low", 0xF1C40F}, {"info", 0x95A5A6}, {"", 0x95A5A6},
	} {
		if got := discordColor(tc.severity); got != tc.want {
			t.Errorf("discordColor(%q) = %#x, want %#x", tc.severity, got, tc.want)
		}
	}
}

func TestSeverityMeets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		have, min string
		want      bool
	}{
		{"critical", "high", true},
		{"high", "critical", false},
		{" Medium ", "medium", true},
		{"low", "medium", false},
		{"low", "low", true},
		{"info", "", true},
		{"", "low", false},
		{"bogus", "low", false},
	} {
		if got := severityMeets(tc.have, tc.min); got != tc.want {
			t.Errorf("severityMeets(%q, %q) = %v, want %v", tc.have, tc.min, got, tc.want)
		}
	}
}

func TestContentTypeFor(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ format, want string }{
		{"cef", "text/plain; charset=utf-8"},
		{" CEF ", "text/plain; charset=utf-8"},
		{"generic", "application/json"},
		{"discord", "application/json"},
		{"", "application/json"},
	} {
		if got := contentTypeFor(tc.format); got != tc.want {
			t.Errorf("contentTypeFor(%q) = %q, want %q", tc.format, got, tc.want)
		}
	}
}

func TestDedupSubkey(t *testing.T) {
	t.Parallel()
	ev := events.ActivityEvent{
		Title: "xss", ToolName: "nmap", ConnID: "c1",
		Payload: map[string]any{"remote_addr": "192.0.2.10", "anomaly": "rate_spike", "job_id": int64(4), "technique_id": "linux-cron-beacon", "box": "web-01"},
	}
	for _, tc := range []struct{ kind, want string }{
		{KindDetectionRegressed, "4|linux-cron-beacon|web-01"},
		{KindVulnerability, "xss"},
		{KindAuthFailed, "192.0.2.10"},
		{KindAnomalyDetected, "rate_spike|nmap|c1"},
		{KindScopeViolation, "nmap"},
		{KindFailedToolSpike, "nmap"},
	} {
		if got := dedupSubkey(ev, tc.kind); got != tc.want {
			t.Errorf("dedupSubkey(%s) = %q, want %q", tc.kind, got, tc.want)
		}
	}
}

func TestPayloadString(t *testing.T) {
	t.Parallel()
	if got := payloadString(events.ActivityEvent{}, "k"); got != "" {
		t.Errorf("nil payload = %q", got)
	}
	ev := events.ActivityEvent{Payload: map[string]any{"n": 3, "s": "v"}}
	if got := payloadString(ev, "n"); got != "" {
		t.Errorf("non-string value = %q, want empty", got)
	}
	if got := payloadString(ev, "missing"); got != "" {
		t.Errorf("missing key = %q", got)
	}
	if got := payloadString(ev, "s"); got != "v" {
		t.Errorf("string value = %q", got)
	}
}

func TestHandleSkipsWithoutHooksOrKind(t *testing.T) {
	t.Parallel()
	d := testDispatcher(t, Config{})
	d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap"})
	if len(d.cooldown) != 0 {
		t.Error("no hooks: cooldown must not be armed")
	}
	d.webhooks = []pgdb.AlertWebhook{{ID: "1", URL: "http://127.0.0.1:1"}}
	d.handle(events.ActivityEvent{Type: events.TypeObjectiveAdded})
	if len(d.cooldown) != 0 {
		t.Error("unclassified event armed a cooldown")
	}
}

func TestCooldownIsPerSubkeyAndExpires(t *testing.T) {
	t.Parallel()
	hs := newHookServer(t, http.StatusOK)
	d := testDispatcher(t, Config{Cooldown: time.Hour})
	d.webhooks = []pgdb.AlertWebhook{{ID: "1", URL: hs.URL, Format: "generic"}}

	d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap"})
	d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "sqlmap"})
	waitBody(t, hs.got, "first nmap delivery")
	waitBody(t, hs.got, "distinct-subkey delivery")

	// Age the nmap entry out of the window: the next one is delivered again.
	d.cooldown["1|scope_violation|nmap"] = time.Now().Add(-2 * time.Hour)
	d.handle(events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap"})
	waitBody(t, hs.got, "post-cooldown nmap delivery")
}

func TestFailedToolWindowDropsStaleFailures(t *testing.T) {
	t.Parallel()
	d := testDispatcher(t, Config{FailedToolWindow: time.Minute, FailedToolThreshold: 3})
	old := time.Now().Add(-2 * time.Minute)
	d.failWin["sqlmap"] = []time.Time{old, old}
	if d.bumpFailedTool("sqlmap") {
		t.Fatal("failures outside the window counted toward a spike")
	}
	if n := len(d.failWin["sqlmap"]); n != 1 {
		t.Errorf("window holds %d entries, want 1", n)
	}
}

func TestDispatcherPruneState(t *testing.T) {
	t.Parallel()
	d := testDispatcher(t, Config{Cooldown: time.Minute, FailedToolWindow: time.Minute})
	now := time.Now()
	d.cooldown["old"] = now.Add(-3 * time.Minute)
	d.cooldown["fresh"] = now.Add(-30 * time.Second)
	d.failWin["gone"] = []time.Time{now.Add(-2 * time.Minute)}
	d.failWin["mixed"] = []time.Time{now.Add(-2 * time.Minute), now.Add(-time.Second)}

	d.pruneState(now)

	if _, ok := d.cooldown["old"]; ok {
		t.Error("stale cooldown entry kept")
	}
	if _, ok := d.cooldown["fresh"]; !ok {
		t.Error("live cooldown entry pruned")
	}
	if _, ok := d.failWin["gone"]; ok {
		t.Error("empty failure window kept")
	}
	if n := len(d.failWin["mixed"]); n != 1 {
		t.Errorf("mixed window holds %d entries, want 1", n)
	}
}

func TestDeliverRequestShape(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, format, secret, contentType, bodyPrefix string
		signed                                        bool
	}{
		{"generic signed", "generic", "s3cret", "application/json", `{"platform":"tester-harness"`, true},
		{"generic unsigned", "generic", "", "application/json", `{"platform":"tester-harness"`, false},
		{"cef signed", "cef", "s3cret", "text/plain; charset=utf-8", "CEF:0|", true},
		{"discord never signed", "discord", "s3cret", "application/json", `{"embeds":`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			type req struct {
				h    http.Header
				body []byte
			}
			got := make(chan req, 1)
			srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				b, _ := io.ReadAll(r.Body)
				got <- req{r.Header.Clone(), b}
			}))
			t.Cleanup(srv.Close)

			d := testDispatcher(t, Config{})
			d.Deliver(pgdb.AlertWebhook{ID: "1", URL: srv.URL, Format: tc.format, Secret: tc.secret}, TestAlert())

			var r req
			select {
			case r = <-got:
			case <-time.After(5 * time.Second):
				t.Fatal("no request arrived")
			}
			if ct := r.h.Get("Content-Type"); ct != tc.contentType {
				t.Errorf("Content-Type = %q, want %q", ct, tc.contentType)
			}
			if ua := r.h.Get("User-Agent"); ua != "tester-harness/alerts" {
				t.Errorf("User-Agent = %q", ua)
			}
			if !strings.HasPrefix(string(r.body), tc.bodyPrefix) {
				t.Errorf("body = %q, want prefix %q", r.body, tc.bodyPrefix)
			}
			sig := r.h.Get("X-Harness-Signature")
			if !tc.signed {
				if sig != "" {
					t.Errorf("unexpected signature %q", sig)
				}
				return
			}
			mac := hmac.New(sha256.New, []byte(tc.secret))
			mac.Write(r.body)
			if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); sig != want {
				t.Errorf("signature = %q, want %q", sig, want)
			}
		})
	}
}

func TestDeliverIsBoundedByHTTPTimeout(t *testing.T) {
	t.Parallel()
	srv := hungServer(t)
	d := testDispatcher(t, Config{HTTPTimeout: 50 * time.Millisecond})
	done := make(chan struct{})
	go func() {
		defer close(done)
		d.Deliver(pgdb.AlertWebhook{ID: "1", URL: srv.URL}, TestAlert())
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("delivery to a hung endpoint was not bounded by HTTPTimeout")
	}
}

func TestDeliverOverSyslogUDP(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, format, msgPrefix string }{
		{"cef record", "cef", "CEF:0|"},
		{"generic json", "generic", `{"platform":"tester-harness"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			pc, err := net.ListenPacket("udp", "127.0.0.1:0")
			if err != nil {
				t.Fatalf("listen: %v", err)
			}
			t.Cleanup(func() { _ = pc.Close() })

			d := testDispatcher(t, Config{HTTPTimeout: 2 * time.Second})
			d.Deliver(pgdb.AlertWebhook{ID: "1", URL: "syslog://" + pc.LocalAddr().String(), Format: tc.format}, TestAlert())

			_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
			buf := make([]byte, 64<<10)
			n, _, err := pc.ReadFrom(buf)
			if err != nil {
				t.Fatalf("read datagram: %v", err)
			}
			frame := string(buf[:n])
			if strings.ContainsAny(frame, "\r\n") {
				t.Fatalf("frame contains a raw newline: %q", frame)
			}
			f := strings.SplitN(frame, " ", 8)
			if len(f) != 8 {
				t.Fatalf("frame has %d fields: %q", len(f), frame)
			}
			if f[0] != "<107>1" || f[3] != "tester-harness" || f[5] != KindScopeViolation || f[6] != "-" {
				t.Errorf("header = %q", f[:7])
			}
			if !strings.HasPrefix(f[7], tc.msgPrefix) {
				t.Errorf("MSG = %q, want prefix %q", f[7], tc.msgPrefix)
			}
			if tc.format == "generic" && !json.Valid([]byte(f[7])) {
				t.Errorf("generic MSG is not valid JSON: %q", f[7])
			}
		})
	}
}
