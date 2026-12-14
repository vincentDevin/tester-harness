package builtin

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"tester-harness/internal/alerting"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

// alertWebhookStore is the part of the webhook store the agent tool uses.
type alertWebhookStore interface {
	List(ctx context.Context) ([]pgdb.AlertWebhook, error)
	Get(ctx context.Context, id string) (*pgdb.AlertWebhook, error)
	Create(ctx context.Context, id string, in pgdb.AlertWebhookInput) (*pgdb.AlertWebhook, error)
	Delete(ctx context.Context, id string) (bool, error)
	GetForDispatch(ctx context.Context, id string) (*pgdb.AlertWebhook, error)
	SetEnabled(ctx context.Context, id string, enabled bool) (bool, error)
}

const webhookOperatorPath = "Operators manage destinations directly in the dashboard (Alerts) or via POST /api/alerts."

// registerAlertWebhookTools exposes alert-webhook management to agents. Alert
// destinations receive every matching finding and event, so an agent may only
// request a change: add and delete are held for operator approval. Destination
// URLs (credentials for chat webhooks) never appear unmasked in anything the
// agent sees or the activity log records: an added target waits disabled, and
// the operator reads its full URL there. Requires Postgres (the webhook
// store); skipped otherwise.
func registerAlertWebhookTools(server *mcp.Server, store *pgdb.AlertWebhooks, approvals *pgdb.Approvals, dispatcher *alerting.Dispatcher, logger *zap.Logger) {
	if store == nil {
		return
	}
	t := &alertWebhookTool{store: store, approvals: execgate.NewOperatorApproval(approvals).Gate, dispatcher: dispatcher, engagement: resolveEngagementID}
	server.RegisterTool(alertWebhookToolDef(), t.handle)
	logger.Info("Alert webhook tools registered successfully", zap.Bool("approval_queue", t.approvals != nil))
}

func alertWebhookToolDef() toolapi.Tool {
	return toolapi.Tool{
		Name:             "alert_webhooks",
		ShortDescription: "Manage outbound alert webhooks (list/add/delete/test); changes need operator approval.",
		Description: "Manage server-side alert delivery. The harness fans matching activity events (findings, " +
			"scope violations, failed-tool spikes, rate/scope anomalies) out to configured webhooks. " +
			"action=list shows them (destination URLs masked); action=test sends a sample alert. " +
			"action=add (format: " + strings.Join(alerting.AgentFormats, " | ") + "; the URL scheme picks the transport: " +
			strings.Join(alerting.URLSchemes, ", ") + ") and action=delete change where findings are sent, " +
			"so each is held for operator approval and needs a bound engagement; state the purpose in `reason`. " +
			"An added target stays disabled until the operator approves it.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"action":       map[string]interface{}{"type": "string", "enum": []string{"list", "add", "delete", "test"}, "description": "list | add | delete | test"},
				"id":           map[string]interface{}{"type": "string", "description": "webhook id (for delete/test)"},
				"name":         map[string]interface{}{"type": "string", "description": "display name (for add)"},
				"url":          map[string]interface{}{"type": "string", "description": "delivery URL (for add): an https webhook, or a syslog collector as syslog+udp://, syslog+tcp:// or syslog+tls://host:port"},
				"format":       map[string]interface{}{"type": "string", "enum": alerting.AgentFormats, "description": "payload format (for add); default " + alerting.FormatGeneric},
				"event_types":  map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}, "description": "optional event-type filter (empty = all)"},
				"min_severity": map[string]interface{}{"type": "string", "description": "optional minimum severity (info|low|medium|high|critical)"},
				"secret":       map[string]interface{}{"type": "string", "description": "optional HMAC signing secret (generic and cef formats)"},
				"reason":       map[string]interface{}{"type": "string", "description": "why this change is needed (add/delete); shown to the approving operator"},
			},
			"required": []string{"action"},
		},
	}
}

type alertWebhookTool struct {
	store      alertWebhookStore
	approvals  execgate.ApprovalGate
	dispatcher *alerting.Dispatcher
	engagement func(context.Context) int64
	timeout    time.Duration
	poll       time.Duration
}

func (t *alertWebhookTool) handle(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
	switch strings.TrimSpace(asString(args["action"])) {
	case "list":
		hooks, err := t.store.List(ctx)
		if err != nil {
			return beaconErr("list failed: " + err.Error()), nil
		}
		if len(hooks) == 0 {
			return beaconText("No alert webhooks configured. Use action=add to request one."), nil
		}
		var b strings.Builder
		for _, h := range hooks {
			fmt.Fprintf(&b, "%s  %-16s %-7s %-28s enabled=%v  sev>=%s  types=%v  last=%s\n",
				h.ID, h.Name, h.Format, alerting.MaskURL(h.URL), h.Enabled, dash(h.MinSeverity), h.EventTypes, dash(h.LastStatus))
		}
		return beaconText(b.String()), nil

	case "add":
		name := strings.TrimSpace(asString(args["name"]))
		dest := strings.TrimSpace(asString(args["url"]))
		if name == "" || dest == "" {
			return beaconErr("name and url are required for add."), nil
		}
		format, err := alerting.ValidateTarget(dest, asString(args["format"]))
		if err != nil {
			return beaconErr("Webhook not added: " + err.Error() + "."), nil
		}
		if args["options"] != nil || args[alerting.OptionTLSCA] != nil {
			return beaconErr("Webhook not added: a target's options, its CA bundle among them, are the operator's to set: " +
				"an agent-supplied trust root would defeat it. " + webhookOperatorPath), nil
		}
		if why := alerting.AgentMayPropose(dest, format); why != "" {
			return beaconErr("Webhook not added: " + why + "."), nil
		}
		engID := t.engagementID(ctx)
		if t.approvals == nil || engID <= 0 {
			_, why := t.approve(ctx, engID, nil, "")
			return beaconErr("Webhook not added: " + why + ". " + webhookOperatorPath), nil
		}
		// The target waits disabled: the dispatcher only sends to enabled
		// targets, and the operator reads the full URL here, so the approval
		// request and its event carry only the masked URL and its digest.
		in := pgdb.AlertWebhookInput{
			Name:        name,
			URL:         dest,
			Format:      format,
			EventTypes:  coverageStrings(args["event_types"]),
			MinSeverity: strings.TrimSpace(asString(args["min_severity"])),
			Secret:      asString(args["secret"]),
		}
		h, err := t.store.Create(ctx, uuid.NewString(), in)
		if err != nil {
			return beaconErr("add failed: " + err.Error()), nil
		}
		masked := alerting.MaskURL(dest)
		ok, why := t.approve(ctx, engID, map[string]any{
			"action": "add", "webhook_id": h.ID, "name": name, "url": masked, "url_sha256": alerting.URLDigest(dest),
			"format": format, "event_types": in.EventTypes, "min_severity": in.MinSeverity,
			"has_secret": in.Secret != "", "agent_reason": asString(args["reason"]),
		}, fmt.Sprintf("agent requests a new alert destination %q -> %s (%s), held disabled as target %s: once approved, every matching finding and event is sent there", name, masked, format, h.ID))
		if !ok {
			msg := "Webhook not added: " + why + ". " + webhookOperatorPath
			if _, err := t.store.Delete(context.WithoutCancel(ctx), h.ID); err != nil {
				msg += " The pending target " + h.ID + " could not be removed and stays disabled."
			}
			return beaconErr(msg), nil
		}
		if enabled, err := t.store.SetEnabled(ctx, h.ID, true); err != nil || !enabled {
			return beaconErr(fmt.Sprintf("Operator approved, but target %s could not be enabled; it stays disabled. %s", h.ID, webhookOperatorPath)), nil
		}
		reload(t.dispatcher)
		return beaconText(fmt.Sprintf("Operator approved. Added webhook %s (%s -> %s). Matching alerts will now dispatch to it.", h.ID, h.Format, masked)), nil

	case "delete":
		id := strings.TrimSpace(asString(args["id"]))
		if id == "" {
			return beaconErr("id is required for delete."), nil
		}
		h, err := t.store.Get(ctx, id)
		if err != nil || h == nil {
			return beaconErr("no webhook with id " + id), nil
		}
		ok, why := t.approve(ctx, t.engagementID(ctx), map[string]any{
			"action": "delete", "id": h.ID, "name": h.Name, "url": alerting.MaskURL(h.URL), "url_sha256": alerting.URLDigest(h.URL),
			"format": h.Format, "agent_reason": asString(args["reason"]),
		}, fmt.Sprintf("agent requests removal of alert destination %q -> %s (target %s): alerts stop reaching it", h.Name, alerting.MaskURL(h.URL), h.ID))
		if !ok {
			return beaconErr("Webhook not deleted: " + why + ". " + webhookOperatorPath), nil
		}
		deleted, err := t.store.Delete(ctx, id)
		if err != nil {
			return beaconErr("delete failed: " + err.Error()), nil
		}
		if !deleted {
			return beaconErr("no webhook with id " + id), nil
		}
		reload(t.dispatcher)
		return beaconText("Operator approved. Deleted webhook " + id), nil

	case "test":
		id := strings.TrimSpace(asString(args["id"]))
		if id == "" {
			return beaconErr("id is required for test."), nil
		}
		h, err := t.store.GetForDispatch(ctx, id)
		if err != nil || h == nil {
			return beaconErr("webhook not found: " + id), nil
		}
		if !h.Enabled {
			return beaconErr("webhook " + id + " is disabled (switched off, or still waiting for approval); only enabled targets can be tested."), nil
		}
		if t.dispatcher == nil {
			return beaconErr("the alert dispatcher is unavailable."), nil
		}
		t.dispatcher.Deliver(*h, alerting.TestAlert())
		return beaconText(fmt.Sprintf("Sent a test alert to %q (%s). Check the destination, and `action=list` for delivery status.", h.Name, alerting.MaskURL(h.URL))), nil

	default:
		return beaconErr("unknown action; use list | add | delete | test"), nil
	}
}

// engagementID is the engagement a change request is attributed to; 0 when
// none is bound.
func (t *alertWebhookTool) engagementID(ctx context.Context) int64 {
	if t.engagement == nil {
		return 0
	}
	return t.engagement(ctx)
}

// approve holds a destination change for an operator decision. With no
// approval queue or no engagement it refuses at once and records nothing.
func (t *alertWebhookTool) approve(ctx context.Context, engID int64, args map[string]any, reason string) (bool, string) {
	a := execgate.OperatorApproval{Gate: t.approvals, Timeout: t.timeout, Poll: t.poll}
	ok, why := a.Request(ctx, engID, "alert_webhooks", execgate.RuleAlertDestination, args, reason)
	if !ok {
		return false, "changing alert destinations requires operator approval, and " + why
	}
	return true, ""
}

func reload(d *alerting.Dispatcher) {
	if d != nil {
		d.Reload()
	}
}

func dash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}
