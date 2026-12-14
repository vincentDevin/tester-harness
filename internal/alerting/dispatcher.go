// Package alerting pushes high-value activity events out to configured webhooks.
// It subscribes to the in-process events bus via the non-blocking, drop-on-full
// Subscribe seam, so alert delivery NEVER back-pressures the tool hot path.
// Routing lives in the alert_webhooks table (DB-backed, multi-target, Generic
// JSON + Discord formats); tuning is via env knobs.
package alerting

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/egress"
	"tester-harness/internal/events"

	"go.uber.org/zap"
)

// Alert kinds. The first four mirror bus event types so webhook event_types
// config reuses the same names; failed_tool_spike is synthesized by the
// dispatcher from a burst of failed tool_call events.
const (
	KindVulnerability    = "vulnerability_recorded"
	KindScopeViolation   = "scope_violation"
	KindToolACLViolation = "tool_acl_violation"
	KindAuthFailed       = "auth_failed"
	KindFailedToolSpike  = "failed_tool_spike"
	// KindAnomalyDetected (Phase G) is OPT-IN: it is excluded from the empty=all
	// high-value defaults set (see matchesType), so a webhook only receives it by
	// explicitly listing "anomaly_detected" in its event_types.
	KindAnomalyDetected = "anomaly_detected"

	// D5 — the technique-level kinds. OPT-IN ONLY, the same posture as
	// KindAnomalyDetected and for a sharper reason: they fire on every attempt
	// including the refusals and the dry runs, so a target receiving them by
	// default would page an operator for the platform working exactly as
	// designed.
	//
	// D1 excluded these from classify entirely, which was right when there was
	// nowhere useful for them to go. D5 gives them a destination — a CEF/syslog
	// stream into the customer's own SIEM, which wants the whole timeline rather
	// than the exception — so they become routable, but only to a target that
	// asks for them by name in event_types. No existing target's behaviour
	// changes.
	KindExploitAttempted = "exploit_attempted"
	KindProofValidated   = "proof_validated"
	KindPayloadGenerated = "payload_generated"

	// KindFindingPriority is a finding's priority decision moving to act,
	// attend or track. OPT-IN ONLY: a target receives it by listing it, and
	// only for decisions at or above its min_priority option (act if unset).
	KindFindingPriority = "finding_priority"

	// KindDetectionRegressed is a detection that fired on a validation job's
	// previous run and is missed now: a defence quietly broke. High value, so
	// it is delivered by default.
	KindDetectionRegressed = "detection_regressed"
)

// streamKinds are the kinds that are opt-in only — never delivered under the
// empty=all-high-value default.
var streamKinds = map[string]bool{
	KindAnomalyDetected:  true,
	KindExploitAttempted: true,
	KindProofValidated:   true,
	KindPayloadGenerated: true,
	KindChainCheckpoint:  true,
	KindFindingPriority:  true,
}

// Config holds the dispatcher's tuning knobs (read from env at the app use-site).
type Config struct {
	Cooldown            time.Duration // per (webhook,kind,subkey) dedup window
	FailedToolWindow    time.Duration // sliding window for the failed-tool spike
	FailedToolThreshold int           // failures-in-window that trip a spike
	HTTPTimeout         time.Duration // per-delivery HTTP timeout
	ReloadInterval      time.Duration // webhook-cache refresh cadence
	// Egress makes the delivery clients; nil applies its defaults.
	Egress *egress.Governor
}

func (c Config) withDefaults() Config {
	if c.Cooldown <= 0 {
		c.Cooldown = 5 * time.Minute
	}
	if c.FailedToolWindow <= 0 {
		c.FailedToolWindow = 5 * time.Minute
	}
	if c.FailedToolThreshold <= 0 {
		c.FailedToolThreshold = 5
	}
	if c.HTTPTimeout <= 0 {
		c.HTTPTimeout = 5 * time.Second
	}
	if c.ReloadInterval <= 0 {
		c.ReloadInterval = 30 * time.Second
	}
	return c
}

type subscribable interface {
	Subscribe(f events.Filter) (<-chan events.ActivityEvent, func())
}

// Dispatcher consumes the bus and fans matching events out to webhooks.
type Dispatcher struct {
	bus    subscribable
	store  *pgdb.AlertWebhooks
	cfg    Config
	logger *zap.Logger

	// clients holds one client per target URL, each pinned to it; a reload
	// drops them with the targets they were made for.
	clMu    sync.Mutex
	clients map[string]*http.Client

	mu       sync.RWMutex
	webhooks []pgdb.AlertWebhook
	// reloadSeq numbers reloads as they start; appliedSeq is the newest one
	// whose result is in webhooks, so a slow older reload never overwrites it.
	reloadSeq, appliedSeq uint64

	// cooldown is written by the Run goroutine and released by a failed
	// delivery, so it has its own lock.
	cdMu     sync.Mutex
	cooldown map[string]time.Time
	// Touched only by the Run goroutine (classify/prune) — no lock.
	failWin map[string][]time.Time
}

// NewDispatcher builds a dispatcher. A nil store/bus yields a no-op Run.
func NewDispatcher(bus subscribable, store *pgdb.AlertWebhooks, cfg Config, logger *zap.Logger) *Dispatcher {
	if logger == nil {
		logger = zap.NewNop()
	}
	cfg = cfg.withDefaults()
	return &Dispatcher{
		bus:      bus,
		store:    store,
		cfg:      cfg,
		logger:   logger,
		clients:  make(map[string]*http.Client),
		cooldown: make(map[string]time.Time),
		failWin:  make(map[string][]time.Time),
	}
}

// Run subscribes to the bus and dispatches until ctx is cancelled. Single
// goroutine: classify/cooldown/spike state is lock-free; deliveries fan out to
// their own goroutines; webhook-cache reloads run off the loop.
func (d *Dispatcher) Run(ctx context.Context) {
	if d == nil || d.bus == nil || d.store == nil {
		return
	}
	d.reload(ctx) // initial synchronous load
	ch, cancel := d.bus.Subscribe(events.Filter{})
	defer cancel()
	t := time.NewTicker(d.cfg.ReloadInterval)
	defer t.Stop()
	d.logger.Info("alert dispatcher started",
		zap.Duration("cooldown", d.cfg.Cooldown),
		zap.Int("failed_tool_threshold", d.cfg.FailedToolThreshold))

	for {
		select {
		case ev := <-ch:
			d.handle(ev)
		case <-t.C:
			go d.reload(ctx)
			d.pruneState(time.Now())
		case <-ctx.Done():
			return
		}
	}
}

// Reload refreshes the enabled-webhook cache immediately (the HTTP handler calls
// it after a CRUD mutation so changes take effect without waiting for the tick).
func (d *Dispatcher) Reload() {
	if d == nil {
		return
	}
	d.reload(context.Background())
}

func (d *Dispatcher) reload(ctx context.Context) {
	if d.store == nil {
		return
	}
	seq := d.startReload()
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	hooks, err := d.store.ListEnabled(rctx)
	if err != nil {
		d.logger.Warn("alert dispatcher: webhook reload failed", zap.Error(err))
		return
	}
	d.applyReload(seq, hooks)
}

// startReload numbers a reload as it starts.
func (d *Dispatcher) startReload() uint64 {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.reloadSeq++
	return d.reloadSeq
}

// applyReload installs a reload's result unless a reload started after it has
// already been applied.
func (d *Dispatcher) applyReload(seq uint64, hooks []pgdb.AlertWebhook) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if seq > d.appliedSeq {
		d.webhooks, d.appliedSeq = hooks, seq
		d.clMu.Lock()
		clear(d.clients)
		d.clMu.Unlock()
	}
}

// clientFor returns the delivery client pinned to a target's URL.
// clientFor is the target's HTTP client: pinned to its URL, and trusting
// only its CA bundle when it has one. Clients are kept per URL and bundle.
func (d *Dispatcher) clientFor(h pgdb.AlertWebhook) (*http.Client, error) {
	bundle, _ := targetCA(h.Options)
	sum := sha256.Sum256([]byte(bundle))
	key := h.URL + "|" + hex.EncodeToString(sum[:])
	d.clMu.Lock()
	defer d.clMu.Unlock()
	if c, ok := d.clients[key]; ok {
		return c, nil
	}
	c, err := d.cfg.Egress.InfraClient(h.URL, egress.Timeout(d.cfg.HTTPTimeout), egress.Purpose("alerts"), egress.TrustPEM(bundle))
	if err != nil {
		return nil, err
	}
	d.clients[key] = c
	return c, nil
}

func (d *Dispatcher) handle(ev events.ActivityEvent) {
	kind, severity, ok := d.classify(ev)
	if !ok {
		return
	}
	d.mu.RLock()
	hooks := d.webhooks
	d.mu.RUnlock()
	if len(hooks) == 0 {
		return
	}

	now := time.Now()
	al := buildAlert(kind, severity, ev)
	for _, h := range hooks {
		if !matchesType(h, kind) {
			continue
		}
		if kind == KindVulnerability && !severityMeets(severity, h.MinSeverity) {
			continue
		}
		if kind == KindFindingPriority && !priorityMeets(payloadString(ev, events.PayloadToOutcome), h.Options) {
			continue
		}
		ckey := h.ID + "|" + kind + "|" + dedupSubkey(ev, kind)
		if !d.takeCooldown(ckey, now) {
			continue
		}
		go d.deliverCooled(h, al, ckey, now)
	}
}

// takeCooldown starts the dedup window for key unless one is running.
func (d *Dispatcher) takeCooldown(key string, now time.Time) bool {
	d.cdMu.Lock()
	defer d.cdMu.Unlock()
	if last, hot := d.cooldown[key]; hot && now.Sub(last) < d.cfg.Cooldown {
		return false
	}
	d.cooldown[key] = now
	return true
}

// deliverCooled delivers an alert whose dedup window started at stamp, and
// ends that window if the delivery failed, so the next matching event is not
// suppressed behind an alert that never arrived.
func (d *Dispatcher) deliverCooled(h pgdb.AlertWebhook, al Alert, key string, stamp time.Time) {
	if status := d.deliver(h, al); !strings.HasPrefix(status, "error") {
		return
	}
	d.cdMu.Lock()
	if d.cooldown[key].Equal(stamp) {
		delete(d.cooldown, key)
	}
	d.cdMu.Unlock()
}

// classify maps an event to an alert kind + severity, or ok=false to ignore it.
// It mutates the failed-tool window (Run goroutine only → no lock).
func (d *Dispatcher) classify(ev events.ActivityEvent) (kind, severity string, ok bool) {
	switch ev.Type {
	case events.TypeVulnerabilityRecorded:
		return KindVulnerability, severityOrDefault(ev.Severity), true
	case events.TypeScopeViolation:
		return KindScopeViolation, "high", true
	case events.TypeToolACLViolation:
		return KindToolACLViolation, "high", true
	case events.TypeAuthFailed:
		return KindAuthFailed, "high", true
	case events.TypeAnomalyDetected:
		return KindAnomalyDetected, severityOrDefault(ev.Severity), true
	case events.TypeDetectionRegressed:
		return KindDetectionRegressed, "high", true
	case events.TypeToolCall:
		if ev.Status == events.StatusFailed && ev.ToolName != "" && d.bumpFailedTool(ev.ToolName) {
			return KindFailedToolSpike, "high", true
		}
		return "", "", false

	// D5 — technique-level events, routable but OPT-IN ONLY (see streamKinds).
	// A SIEM wants the whole timeline; an alert target wants the exception, and
	// still gets nothing here unless it names these types explicitly.
	//
	// Severity is deliberately low rather than derived from the outcome: these
	// are a timeline, not a judgement, and a stream that shouted at a SIEM on
	// every attempt would be tuned out on day one.
	case events.TypeExploitAttempted:
		return KindExploitAttempted, "info", true
	case events.TypeProofValidated:
		return KindProofValidated, "info", true
	case events.TypePayloadGenerated:
		return KindPayloadGenerated, "info", true
	case events.TypeFindingPriorityChanged:
		sev, ok := map[string]string{"act": "high", "attend": "medium", "track": "low"}[payloadString(ev, events.PayloadToOutcome)]
		return KindFindingPriority, sev, ok

	default:
		return "", "", false
	}
}

// bumpFailedTool records a failed tool call and reports whether the trailing
// window now meets the spike threshold.
func (d *Dispatcher) bumpFailedTool(tool string) bool {
	now := time.Now()
	cutoff := now.Add(-d.cfg.FailedToolWindow)
	win := d.failWin[tool]
	kept := win[:0]
	for _, ts := range win {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	d.failWin[tool] = kept
	return len(kept) >= d.cfg.FailedToolThreshold
}

// pruneState drops stale cooldown + failed-tool-window entries so the maps don't
// grow unbounded over a long uptime. Run-goroutine only.
func (d *Dispatcher) pruneState(now time.Time) {
	cdCutoff := now.Add(-2 * d.cfg.Cooldown)
	d.cdMu.Lock()
	for k, ts := range d.cooldown {
		if ts.Before(cdCutoff) {
			delete(d.cooldown, k)
		}
	}
	d.cdMu.Unlock()
	winCutoff := now.Add(-d.cfg.FailedToolWindow)
	for tool, win := range d.failWin {
		kept := win[:0]
		for _, ts := range win {
			if ts.After(winCutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(d.failWin, tool)
		} else {
			d.failWin[tool] = kept
		}
	}
}

// deliver sends one alert to one target, records the outcome on the target
// and returns it ("sent", an HTTP status code, or "error: ...").
func (d *Dispatcher) deliver(h pgdb.AlertWebhook, al Alert) string {
	status := d.send(h, al)
	d.recordStatus(h.ID, status)
	return status
}

// send delivers the alert over the target's transport and reports the
// outcome, with the target's secret masked out of it.
func (d *Dispatcher) send(h pgdb.AlertWebhook, al Alert) string {
	status := d.transport(h, al)
	if h.Secret != "" {
		status = strings.ReplaceAll(status, h.Secret, "[masked]")
	}
	return status
}

// transport picks the transport by the URL scheme, independent of format.
func (d *Dispatcher) transport(h pgdb.AlertWebhook, al Alert) string {
	_, roots := targetCA(h.Options)
	if isSMTPURL(h.URL) {
		return sendSMTP(d.cfg.Egress, h, al, d.cfg.HTTPTimeout, roots)
	}
	body, sig := buildPayload(h, al)

	// D5 — transport is chosen by the URL scheme, independent of format. A dead
	// collector degrades exactly as a dead webhook does: the failure lands on
	// the target's delivery status, this goroutine returns, and the tool hot
	// path never learns about it.
	if isSyslogURL(h.URL) {
		record := string(body)
		if !strings.EqualFold(strings.TrimSpace(h.Format), FormatCEFName) {
			// A JSON blob is legal in a syslog MSG, but it must still be one
			// line or it splits the record.
			record = cefStripNewlines(record)
		}
		framed := formatSyslog5424(al.Severity, syslogHostname(), "tester-harness", al.Kind, record)
		return sendSyslog(d.cfg.Egress, h.URL, framed, d.cfg.HTTPTimeout, roots)
	}

	client, err := d.clientFor(h)
	if err != nil {
		return "error: " + err.Error()
	}
	target := h.URL
	if strings.EqualFold(strings.TrimSpace(h.Format), FormatTelegram) {
		// The Bot API names the bot by its token in the path; the token is
		// the target's secret and is masked out of anything recorded.
		if h.Secret == "" {
			return "error: a telegram target needs its bot token as the secret"
		}
		target = strings.TrimRight(h.URL, "/") + "/bot" + h.Secret + "/sendMessage"
	}
	return d.post(client, h, target, body, sig, al)
}

// post sends body to target over client and reports the outcome.
func (d *Dispatcher) post(client *http.Client, h pgdb.AlertWebhook, target string, body []byte, sig string, al Alert) string {
	ctx, cancel := context.WithTimeout(context.Background(), d.cfg.HTTPTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return "error: " + err.Error()
	}
	req.Header.Set("Content-Type", contentTypeFor(h.Format))
	if sig != "" {
		req.Header.Set("X-Harness-Signature", sig)
	}
	if al.idempotencyKey != "" {
		req.Header.Set("Idempotency-Key", al.idempotencyKey)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "error: " + err.Error()
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	status := strconv.Itoa(resp.StatusCode)
	if resp.StatusCode >= 300 {
		status = "error: HTTP " + status
	}
	return status
}

// Deliver sends one alert to one webhook synchronously, for the "Test"
// endpoint. The outcome is recorded on the target, best-effort.
func (d *Dispatcher) Deliver(h pgdb.AlertWebhook, al Alert) {
	d.deliver(h, al)
}

func (d *Dispatcher) recordStatus(id, status string) {
	if d.store == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := d.store.UpdateDeliveryStatus(ctx, id, status, time.Now()); err != nil {
		d.logger.Warn("alert dispatcher: record status failed", zap.String("webhook", id), zap.Error(err))
	}
}

// --- payload shaping ---------------------------------------------------------

// Alert is the normalized high-value event handed to a webhook.
type Alert struct {
	Kind     string               `json:"kind"`
	Severity string               `json:"severity"`
	Title    string               `json:"title"`
	Summary  string               `json:"summary"`
	Event    events.ActivityEvent `json:"event"`

	// idempotencyKey, when set, is sent as the Idempotency-Key header so a
	// receiver can drop a copy it already has.
	idempotencyKey string
}

func buildAlert(kind, severity string, ev events.ActivityEvent) Alert {
	title, summary := describe(kind, severity, ev)
	return Alert{Kind: kind, Severity: severity, Title: title, Summary: summary, Event: ev}
}

// TestAlert builds a synthetic alert for the "Test" endpoint.
func TestAlert() Alert {
	return buildAlert(KindScopeViolation, "high", events.ActivityEvent{
		Type:      events.TypeScopeViolation,
		Source:    events.SourceSystem,
		Status:    events.StatusFailed,
		ToolName:  "nmap",
		Title:     "test alert",
		CreatedAt: time.Time{},
		Payload:   map[string]any{"reason": "this is a tester-harness alert webhook test"},
	})
}

func describe(kind, severity string, ev events.ActivityEvent) (title, summary string) {
	switch kind {
	case KindVulnerability:
		t := ev.Title
		if t == "" {
			t = "finding"
		}
		return fmt.Sprintf("[%s] Finding: %s", strings.ToUpper(severity), t),
			fmt.Sprintf("%s-severity finding recorded%s", severity, engagementSuffix(ev))
	case KindScopeViolation:
		return "[scope_violation] " + ev.ToolName,
			"out-of-scope tool call rejected" + reasonSuffix(ev) + engagementSuffix(ev)
	case KindToolACLViolation:
		return "[tool_acl_violation] " + ev.ToolName,
			"tool call rejected by the connection's role ACL" + reasonSuffix(ev)
	case KindAuthFailed:
		return "[auth_failed]",
			"rejected inbound MCP credential from " + payloadString(ev, "remote_addr")
	case KindFailedToolSpike:
		return "[failed_tool_spike] " + ev.ToolName,
			"repeated failures for tool " + ev.ToolName
	case KindAnomalyDetected:
		t := ev.Title
		if t == "" {
			t = "anomaly detected"
		}
		what := payloadString(ev, "anomaly")
		if what == "" {
			what = t
		}
		return "[anomaly] " + t,
			"anomaly: " + what + engagementSuffix(ev)
	case KindFindingPriority:
		to, from := payloadString(ev, events.PayloadToOutcome), payloadString(ev, events.PayloadFromOutcome)
		moved := "is now " + to
		if from != "" {
			moved = "moved from " + from + " to " + to
		}
		finding := fmt.Sprint(ev.Payload[events.PayloadFindingID])
		return fmt.Sprintf("[%s] Finding #%s", strings.ToUpper(to), finding),
			fmt.Sprintf("finding #%s's priority %s%s", finding, moved, engagementSuffix(ev))
	default:
		return "[" + kind + "]", ev.Title
	}
}

// priorityMeets reports whether a priority decision is at or above the
// target's min_priority option, act when it has none.
func priorityMeets(outcome string, opts map[string]any) bool {
	minPriority, _ := opts[OptionMinPriority].(string)
	if priorityRank[minPriority] == 0 {
		minPriority = "act"
	}
	return priorityRank[outcome] >= priorityRank[minPriority]
}

// buildPayload renders an alert in the target's format (see Formats). Any
// other value is delivered as generic JSON, as it always was; the column's
// CHECK keeps new ones out.
func buildPayload(h pgdb.AlertWebhook, al Alert) (body []byte, signature string) {
	switch strings.ToLower(strings.TrimSpace(h.Format)) {
	case FormatDiscord:
		body, _ = json.Marshal(discordPayload(al, h))
		return body, ""

	case FormatSlack:
		body, _ = json.Marshal(map[string]any{"text": slackEscape("*" + al.Title + "*\n" + al.Summary)})
		return body, ""

	case FormatTelegram:
		// Plain text: no parse_mode, so target text is never read as markup.
		body, _ = json.Marshal(map[string]any{"chat_id": h.Options[OptionChatID], "text": al.Title + "\n" + al.Summary,
			"disable_web_page_preview": true})
		return body, ""

	case FormatCEFName:
		// CEF is a line format, not JSON. Signed like the generic payload when
		// a secret is set: a webhook receiving CEF over HTTP still wants to know
		// the body came from us, and syslog transports simply ignore the
		// signature since there is no header to carry it.
		body = []byte(FormatCEF(al))

	default:
		body, _ = json.Marshal(struct {
			Platform string `json:"platform"`
			Alert
		}{Platform: "tester-harness", Alert: al})
	}

	if h.Secret != "" {
		mac := hmac.New(sha256.New, []byte(h.Secret))
		mac.Write(body)
		signature = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	return body, signature
}

// slackEscape escapes the three characters Slack reads as markup, so target
// text cannot mention a channel or forge a link.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// contentTypeFor reports the Content-Type for an HTTP delivery of this format.
func contentTypeFor(format string) string {
	if strings.EqualFold(strings.TrimSpace(format), FormatCEFName) {
		return "text/plain; charset=utf-8"
	}
	return "application/json"
}

func discordPayload(al Alert, h pgdb.AlertWebhook) map[string]any {
	fields := []map[string]any{
		{"name": "Severity", "value": al.Severity, "inline": true},
		{"name": "Kind", "value": al.Kind, "inline": true},
	}
	if al.Event.ToolName != "" {
		fields = append(fields, map[string]any{"name": "Tool", "value": al.Event.ToolName, "inline": true})
	}
	if al.Event.EngagementID != 0 {
		fields = append(fields, map[string]any{"name": "Engagement", "value": strconv.FormatInt(al.Event.EngagementID, 10), "inline": true})
	}
	username := h.DiscordUsername
	if username == "" {
		username = "tester-harness"
	}
	payload := map[string]any{
		"username": username,
		"embeds": []map[string]any{{
			"title":       al.Title,
			"description": al.Summary,
			"color":       discordColor(al.Severity),
			"fields":      fields,
		}},
	}
	if h.DiscordAvatarURL != "" {
		payload["avatar_url"] = h.DiscordAvatarURL
	}
	return payload
}

func discordColor(severity string) int {
	switch strings.ToLower(severity) {
	case "critical":
		return 0x992D22
	case "high":
		return 0xE74C3C
	case "medium":
		return 0xE67E22
	case "low":
		return 0xF1C40F
	default:
		return 0x95A5A6
	}
}

// --- helpers -----------------------------------------------------------------

func matchesType(h pgdb.AlertWebhook, kind string) bool {
	if len(h.EventTypes) == 0 {
		// empty = all high-value defaults, EXCEPT the opt-in kinds: a target
		// must list those explicitly to receive them. Adding the D5 stream
		// kinds here is what keeps every EXISTING webhook's behaviour
		// byte-identical after this change.
		return !streamKinds[kind]
	}
	return slices.Contains(h.EventTypes, kind)
}

func dedupSubkey(ev events.ActivityEvent, kind string) string {
	switch kind {
	case KindVulnerability:
		return ev.Title
	case KindAuthFailed:
		return payloadString(ev, "remote_addr")
	case KindAnomalyDetected:
		// Key on the specific anomaly + its subject so distinct anomalies aren't
		// cross-suppressed at the webhook layer (the detector also de-dups upstream).
		return payloadString(ev, "anomaly") + "|" + ev.ToolName + "|" + ev.ConnID
	case KindFindingPriority:
		return fmt.Sprint(ev.Payload[events.PayloadFindingID]) + "|" + payloadString(ev, events.PayloadToOutcome)
	case KindDetectionRegressed:
		// Each regressed pair is its own alert; one run can regress several.
		return fmt.Sprint(ev.Payload["job_id"]) + "|" + payloadString(ev, "technique_id") + "|" + payloadString(ev, "box")
	default:
		return ev.ToolName
	}
}

func severityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func severityMeets(have, floor string) bool { return severityRank(have) >= severityRank(floor) }

func severityOrDefault(s string) string {
	if strings.TrimSpace(s) == "" {
		return "info"
	}
	return s
}

func payloadString(ev events.ActivityEvent, key string) string {
	if ev.Payload == nil {
		return ""
	}
	if v, ok := ev.Payload[key].(string); ok {
		return v
	}
	return ""
}

func reasonSuffix(ev events.ActivityEvent) string {
	if r := payloadString(ev, "reason"); r != "" {
		return ": " + r
	}
	return ""
}

func engagementSuffix(ev events.ActivityEvent) string {
	if ev.EngagementID != 0 {
		return fmt.Sprintf(" (engagement %d)", ev.EngagementID)
	}
	return ""
}
