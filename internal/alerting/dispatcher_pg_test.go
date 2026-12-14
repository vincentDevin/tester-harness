package alerting

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/testkit/pgtest"
)

func newWebhookStore(t *testing.T) (*pgdb.Pool, *pgdb.AlertWebhooks) {
	t.Helper()
	dsn := pgtest.Acquire(t)
	pool, err := pgdb.New(context.Background(), dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool, pgdb.NewAlertWebhooks(pool)
}

func createHook(t *testing.T, store *pgdb.AlertWebhooks, id string, in pgdb.AlertWebhookInput) {
	t.Helper()
	if in.Name == "" {
		in.Name = id
	}
	if in.Format == "" {
		in.Format = FormatGeneric
	}
	if in.MinSeverity == "" {
		in.MinSeverity = "high"
	}
	if _, err := store.Create(context.Background(), id, in); err != nil {
		t.Fatalf("create webhook %s: %v", id, err)
	}
}

func getHook(t *testing.T, store *pgdb.AlertWebhooks, id string) *pgdb.AlertWebhook {
	t.Helper()
	h, err := store.Get(context.Background(), id)
	if err != nil || h == nil {
		t.Fatalf("get webhook %s: %v (nil=%v)", id, err, h == nil)
	}
	return h
}

func TestDeliverRecordsStatusPG(t *testing.T) {
	t.Parallel()
	_, store := newWebhookStore(t)

	ok := newHookServer(t, http.StatusOK)
	noContent := newHookServer(t, http.StatusNoContent)
	notFound := newHookServer(t, http.StatusNotFound)
	broken := newHookServer(t, http.StatusInternalServerError)
	hung := hungServer(t)
	collector, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = collector.Close() })

	for i, tc := range []struct {
		name, url, format string
		timeout           time.Duration
		want              string // exact status, or a prefix when it ends in "*"
		contains          string
	}{
		{name: "2xx", url: ok.URL, want: "200"},
		{name: "204", url: noContent.URL, want: "204"},
		{name: "404", url: notFound.URL, want: "error: HTTP 404"},
		{name: "500 cef", url: broken.URL, format: FormatCEFName, want: "error: HTTP 500"},
		{name: "timeout", url: hung.URL, timeout: 100 * time.Millisecond, want: "error: *", contains: "exceeded"},
		{name: "refused", url: "http://127.0.0.1:1", want: "error: *"},
		{name: "malformed url", url: "://bad", want: "error: *", contains: "not an http(s) URL"},
		{name: "syslog udp", url: "syslog://" + collector.LocalAddr().String(), format: FormatCEFName, want: "sent"},
		{name: "syslog dead tcp", url: "syslog+tcp://127.0.0.1:1", want: "error: *"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			id := fmt.Sprintf("wh-%d", i)
			createHook(t, store, id, pgdb.AlertWebhookInput{URL: tc.url, Format: tc.format, Enabled: true})
			h, err := store.GetForDispatch(context.Background(), id)
			if err != nil || h == nil {
				t.Fatalf("get for dispatch: %v", err)
			}

			d := NewDispatcher(nil, store, Config{HTTPTimeout: tc.timeout}, nil)
			d.Deliver(*h, TestAlert())

			got := getHook(t, store, id)
			if prefix, isPrefix := strings.CutSuffix(tc.want, "*"); isPrefix {
				if !strings.HasPrefix(got.LastStatus, prefix) {
					t.Errorf("status = %q, want prefix %q", got.LastStatus, prefix)
				}
			} else if got.LastStatus != tc.want {
				t.Errorf("status = %q, want %q", got.LastStatus, tc.want)
			}
			if !strings.Contains(got.LastStatus, tc.contains) {
				t.Errorf("status = %q, want it to mention %q", got.LastStatus, tc.contains)
			}
			if got.LastSentAt == nil {
				t.Error("last_sent_at not recorded")
			}
		})
	}
}

func TestDispatcherRunPG(t *testing.T) {
	t.Parallel()
	_, store := newWebhookStore(t)

	live := newHookServer(t, http.StatusOK)
	off := newHookServer(t, http.StatusOK)
	authOnly := newHookServer(t, http.StatusOK)
	createHook(t, store, "wh-live", pgdb.AlertWebhookInput{URL: live.URL, Enabled: true, Secret: "s3cret"})
	createHook(t, store, "wh-off", pgdb.AlertWebhookInput{URL: off.URL, Enabled: false})
	createHook(t, store, "wh-auth", pgdb.AlertWebhookInput{URL: authOnly.URL, Enabled: true, EventTypes: []string{KindAuthFailed}})

	bus := newChanBus()
	d := NewDispatcher(bus, store, Config{Cooldown: time.Hour}, nil)
	stop := startRun(t, d.Run)

	bus.ch <- events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "nmap"}
	if body := waitBody(t, live.got, "live hook delivery"); !contains(body, `"kind":"scope_violation"`) {
		t.Errorf("unexpected body: %s", body)
	}
	eventually(t, "live hook status", func() bool { return getHook(t, store, "wh-live").LastStatus == "200" })
	if off.hits.Load() != 0 || getHook(t, store, "wh-off").LastStatus != "" {
		t.Error("disabled hook received a delivery")
	}
	if authOnly.hits.Load() != 0 {
		t.Error("hook filtered to auth_failed received a scope violation")
	}

	// A hook added later is live as soon as Reload returns.
	fresh := newHookServer(t, http.StatusOK)
	createHook(t, store, "wh-fresh", pgdb.AlertWebhookInput{URL: fresh.URL, Enabled: true})
	d.Reload()
	bus.ch <- events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: "sqlmap"}
	waitBody(t, fresh.got, "delivery to a hook added before Reload")

	stop()
	if !bus.subscribed.Load() || !bus.released.Load() {
		t.Errorf("subscription not held and released: subscribed=%v released=%v",
			bus.subscribed.Load(), bus.released.Load())
	}
}

// TestDispatcherReloadTickPG: with no explicit Reload, the periodic tick picks
// up a hook created after Run started.
func TestDispatcherReloadTickPG(t *testing.T) {
	t.Parallel()
	_, store := newWebhookStore(t)

	bus := newChanBus()
	d := NewDispatcher(bus, store, Config{Cooldown: time.Hour, ReloadInterval: 5 * time.Millisecond}, nil)
	startRun(t, d.Run)
	// The unbuffered send returns once the loop is running, i.e. after the
	// initial load, so only a tick can pick up the hook created next.
	bus.ch <- events.ActivityEvent{Type: events.TypeObjectiveAdded}

	late := newHookServer(t, http.StatusOK)
	createHook(t, store, "wh-late", pgdb.AlertWebhookInput{URL: late.URL, Enabled: true})

	deadline := time.Now().Add(5 * time.Second)
	for i := 0; ; i++ {
		// Distinct tool names keep each event outside the cooldown.
		bus.ch <- events.ActivityEvent{Type: events.TypeScopeViolation, ToolName: fmt.Sprintf("tool-%d", i)}
		select {
		case <-late.got:
			return
		case <-time.After(10 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatal("reload tick never picked up the new hook")
		}
	}
}

// TestDispatcherStoreFailuresPG: a dead store is logged, the last good cache
// is kept, and deliveries still go out.
func TestDispatcherStoreFailuresPG(t *testing.T) {
	t.Parallel()
	pool, store := newWebhookStore(t)
	hs := newHookServer(t, http.StatusOK)
	createHook(t, store, "wh-1", pgdb.AlertWebhookInput{URL: hs.URL, Enabled: true})

	core, logs := observer.New(zap.WarnLevel)
	d := NewDispatcher(nil, store, Config{}, zap.New(core))
	d.Reload()
	if len(d.webhooks) != 1 {
		t.Fatalf("cache holds %d hooks, want 1", len(d.webhooks))
	}

	pool.Close()
	d.Reload()
	if len(d.webhooks) != 1 {
		t.Errorf("failed reload replaced the cache: %d hooks", len(d.webhooks))
	}
	if n := logs.FilterMessage("alert dispatcher: webhook reload failed").Len(); n != 1 {
		t.Errorf("reload failure logged %d times, want 1", n)
	}

	d.Deliver(d.webhooks[0], TestAlert())
	waitBody(t, hs.got, "delivery with a dead store")
	if n := logs.FilterMessage("alert dispatcher: record status failed").Len(); n != 1 {
		t.Errorf("status-record failure logged %d times, want 1", n)
	}
}
