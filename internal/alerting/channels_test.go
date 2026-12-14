package alerting

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
)

// fakeBotToken stands in for a Telegram bot token; it is not one.
const fakeBotToken = "aaaa-bbbb-aaaa-bbbb"

// TestGoldenSlackPayload pins the Slack incoming-webhook message: the title in
// bold, then the summary, with the characters Slack reads as markup escaped.
func TestGoldenSlackPayload(t *testing.T) {
	body, sig := buildPayload(pgdb.AlertWebhook{Format: FormatSlack, Secret: "s"}, goldenAlert())
	if sig != "" {
		t.Errorf("a Slack message was signed: %q", sig)
	}
	assertGolden(t, "slack.golden.json", indented(t, body))

	al := goldenAlert()
	al.Title = "<!channel> & <https://evil.example|click>"
	body, _ = buildPayload(pgdb.AlertWebhook{Format: FormatSlack}, al)
	var msg struct{ Text string }
	if err := json.Unmarshal(body, &msg); err != nil || strings.Contains(msg.Text, "<!channel>") ||
		!strings.HasPrefix(msg.Text, "*&lt;!channel&gt; &amp; &lt;https://evil.example|click&gt;*") {
		t.Errorf("target text was not escaped for Slack: %q (%v)", msg.Text, err)
	}
}

// TestGoldenTelegramPayload pins the Bot API sendMessage body: plain text,
// with no parse mode, to the target's chat.
func TestGoldenTelegramPayload(t *testing.T) {
	body, sig := buildPayload(pgdb.AlertWebhook{Format: FormatTelegram, Secret: fakeBotToken,
		Options: map[string]any{OptionChatID: "-1001234567890"}}, goldenAlert())
	if sig != "" || strings.Contains(string(body), fakeBotToken) {
		t.Errorf("a Telegram message carries a signature %q or the token: %s", sig, body)
	}
	assertGolden(t, "telegram.golden.json", indented(t, body))
}

// A Telegram target posts to its bot's sendMessage, and its token never
// reaches the recorded delivery status, even when the API echoes the path.
func TestTelegramDeliveryKeepsTheToken(t *testing.T) {
	var mu sync.Mutex
	var path string
	status := http.StatusOK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		path = r.URL.Path
		mu.Unlock()
		w.WriteHeader(status)
	}))
	defer srv.Close()
	d := testDispatcher(t, Config{})
	h := pgdb.AlertWebhook{ID: "t", URL: srv.URL + "/", Format: FormatTelegram, Secret: fakeBotToken,
		Options: map[string]any{OptionChatID: "42"}}
	if got := d.send(h, goldenAlert()); got != "200" {
		t.Fatalf("send = %q", got)
	}
	mu.Lock()
	if path != "/bot"+fakeBotToken+"/sendMessage" {
		t.Errorf("posted to %q", path)
	}
	mu.Unlock()

	srv.Close()
	if got := d.send(h, goldenAlert()); !strings.HasPrefix(got, "error") || strings.Contains(got, fakeBotToken) || !strings.Contains(got, "[masked]") {
		t.Errorf("a failed delivery's status = %q", got)
	}
	h.Secret = ""
	if got := d.send(h, goldenAlert()); !strings.Contains(got, "needs its bot token") {
		t.Errorf("a telegram target with no token = %q", got)
	}
}

// A finding_priority alert is opt-in, and fires only for decisions at or
// above the target's min_priority (act when it has none).
func TestFindingPriorityAlerts(t *testing.T) {
	hs := newHookServer(t, http.StatusOK)
	d := testDispatcher(t, Config{Cooldown: time.Hour})
	d.webhooks = []pgdb.AlertWebhook{
		{ID: "defaults", URL: hs.URL + "/defaults", Format: FormatGeneric},
		{ID: "act", URL: hs.URL + "/act", Format: FormatGeneric, EventTypes: []string{KindFindingPriority}},
		{ID: "attend", URL: hs.URL + "/attend", Format: FormatGeneric, EventTypes: []string{KindFindingPriority},
			Options: map[string]any{OptionMinPriority: "attend"}},
	}
	moved := func(finding int64, from, to string) events.ActivityEvent {
		return events.ActivityEvent{Type: events.TypeFindingPriorityChanged, EngagementID: 3,
			Payload: map[string]any{events.PayloadFindingID: finding, events.PayloadFromOutcome: from, events.PayloadToOutcome: to}}
	}

	d.handle(moved(7, "track", "attend"))
	body := string(waitBody(t, hs.got, "the attend alert"))
	if !strings.Contains(body, `"kind":"finding_priority"`) || !strings.Contains(body, "[ATTEND] Finding #7") ||
		!strings.Contains(body, "moved from track to attend") {
		t.Errorf("alert = %s", body)
	}
	time.Sleep(200 * time.Millisecond)
	if n := hs.hits.Load(); n != 1 {
		t.Errorf("an attend decision reached %d targets, want only the one at attend", n)
	}

	d.handle(moved(8, "", "act"))
	waitBody(t, hs.got, "the first act alert")
	waitBody(t, hs.got, "the second act alert")
	time.Sleep(200 * time.Millisecond)
	if n := hs.hits.Load(); n != 3 {
		t.Errorf("deliveries = %d, want 3: the target with defaults never opted in", n)
	}

	if _, _, ok := d.classify(moved(9, "act", "")); ok {
		t.Error("a priority event with no outcome was classified")
	}
	if title, summary := describe(KindFindingPriority, "high", moved(9, "", "act")); title != "[ACT] Finding #9" ||
		!strings.Contains(summary, "is now act") {
		t.Errorf("describe = %q, %q", title, summary)
	}
}
