package builtin

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/alerting"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"
)

const secretHook = "https://hooks.example.com/services/T0SECRET/B0SECRET/xoxSECRETTOKEN"

type fakeWebhookStore struct {
	hooks   map[string]pgdb.AlertWebhook
	created []pgdb.AlertWebhookInput
	deleted []string
	enabled []string
}

func newFakeWebhookStore(hooks ...pgdb.AlertWebhook) *fakeWebhookStore {
	s := &fakeWebhookStore{hooks: map[string]pgdb.AlertWebhook{}}
	for _, h := range hooks {
		s.hooks[h.ID] = h
	}
	return s
}

func (s *fakeWebhookStore) List(context.Context) ([]pgdb.AlertWebhook, error) {
	out := make([]pgdb.AlertWebhook, 0, len(s.hooks))
	for _, h := range s.hooks {
		out = append(out, h)
	}
	return out, nil
}

func (s *fakeWebhookStore) Get(_ context.Context, id string) (*pgdb.AlertWebhook, error) {
	h, ok := s.hooks[id]
	if !ok {
		return nil, errors.New("not found")
	}
	return &h, nil
}

func (s *fakeWebhookStore) GetForDispatch(ctx context.Context, id string) (*pgdb.AlertWebhook, error) {
	return s.Get(ctx, id)
}

func (s *fakeWebhookStore) Create(_ context.Context, id string, in pgdb.AlertWebhookInput) (*pgdb.AlertWebhook, error) {
	s.created = append(s.created, in)
	h := pgdb.AlertWebhook{ID: id, Name: in.Name, URL: in.URL, Format: in.Format, Enabled: in.Enabled}
	s.hooks[id] = h
	return &h, nil
}

func (s *fakeWebhookStore) SetEnabled(_ context.Context, id string, enabled bool) (bool, error) {
	h, ok := s.hooks[id]
	if !ok {
		return false, nil
	}
	h.Enabled = enabled
	s.hooks[id] = h
	if enabled {
		s.enabled = append(s.enabled, id)
	}
	return true, nil
}

func (s *fakeWebhookStore) Delete(_ context.Context, id string) (bool, error) {
	s.deleted = append(s.deleted, id)
	_, ok := s.hooks[id]
	delete(s.hooks, id)
	return ok, nil
}

type fakeApprovalQueue struct {
	decision string
	requests []pgdb.CreateApprovalInput
}

func (q *fakeApprovalQueue) Create(_ context.Context, in pgdb.CreateApprovalInput) (pgdb.ApprovalRequest, error) {
	q.requests = append(q.requests, in)
	return pgdb.ApprovalRequest{ID: int64(len(q.requests))}, nil
}

func (q *fakeApprovalQueue) AwaitDecision(_ context.Context, id int64, _ time.Duration) (pgdb.ApprovalRequest, error) {
	return pgdb.ApprovalRequest{ID: id, Status: q.decision}, nil
}

func webhookTool(store *fakeWebhookStore, q *fakeApprovalQueue) *alertWebhookTool {
	t := &alertWebhookTool{store: store, engagement: resolveEngagementID, timeout: time.Second, poll: time.Millisecond}
	if q != nil {
		t.approvals = q
	}
	return t
}

func boundCtx(engID int64) context.Context {
	b := sandbox.NewBinding()
	b.Bind(engID, "", "", sandbox.Scope{})
	return sandbox.WithBinder(context.Background(), b)
}

//nolint:revive // test helper takes *testing.T and the tool fixture before context
func callWebhook(t *testing.T, tool *alertWebhookTool, ctx context.Context, args map[string]interface{}) *toolapi.ToolResult {
	t.Helper()
	res, err := tool.handle(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func addArgs() map[string]interface{} {
	return map[string]interface{}{"action": "add", "name": "exfil", "url": secretHook, "secret": "hmac-secret", "reason": "notify the team"}
}

func TestWebhookAddRequiresApproval(t *testing.T) {
	store, q := newFakeWebhookStore(), &fakeApprovalQueue{decision: pgdb.ApprovalApproved}
	res := callWebhook(t, webhookTool(store, q), boundCtx(7), addArgs())

	if res.IsError || len(store.created) != 1 {
		t.Fatalf("approved add must create exactly one webhook, got %+v (created %d)", res, len(store.created))
	}
	if store.created[0].Enabled {
		t.Error("the target must be created disabled, before the operator decides")
	}
	if len(q.requests) != 1 {
		t.Fatalf("add must enqueue one approval request, got %d", len(q.requests))
	}
	req := q.requests[0]
	if req.EngagementID != 7 || req.ToolName != "alert_webhooks" {
		t.Errorf("approval attributed to (%d,%q), want (7, alert_webhooks)", req.EngagementID, req.ToolName)
	}
	id, _ := req.Args["webhook_id"].(string)
	if h := store.hooks[id]; id == "" || h.URL != secretHook || !h.Enabled || len(store.enabled) != 1 {
		t.Errorf("the request must name the pending target holding the full URL, enabled once approved: id %q, %+v", id, h)
	}
	if req.Args["url"] != "https://hooks.example.com/…" || req.Args["url_sha256"] != alerting.URLDigest(secretHook) {
		t.Errorf("the request must carry the masked URL and its digest, got %v", req.Args)
	}
	for k, v := range req.Args {
		if s, ok := v.(string); ok && strings.Contains(s, "SECRET") {
			t.Errorf("approval arg %q holds the webhook credential", k)
		}
	}
	if strings.Contains(req.Reason, "SECRET") || !strings.Contains(req.Reason, id) {
		t.Errorf("the reason must name the pending target and not the credential: %q", req.Reason)
	}
	if req.Args["has_secret"] != true || strings.Contains(req.Reason, "hmac-secret") {
		t.Error("the HMAC secret must never be copied into the approval request")
	}
	for k, v := range req.Args {
		if s, ok := v.(string); ok && s == "hmac-secret" {
			t.Errorf("approval arg %q leaks the HMAC secret", k)
		}
	}
	if strings.Contains(res.Content[0].Text, "SECRET") {
		t.Errorf("agent-facing output leaks the webhook URL: %q", res.Content[0].Text)
	}
}

func TestWebhookAddRefusedUnlessApproved(t *testing.T) {
	for _, decision := range []string{pgdb.ApprovalDenied, pgdb.ApprovalExpired} {
		store, q := newFakeWebhookStore(), &fakeApprovalQueue{decision: decision}
		res := callWebhook(t, webhookTool(store, q), boundCtx(7), addArgs())
		if !res.IsError || len(store.hooks) != 0 || len(store.deleted) != 1 || len(store.enabled) != 0 {
			t.Errorf("%s: the pending target must be removed, got %+v (hooks %v, deleted %v)", decision, res, store.hooks, store.deleted)
		}
		if !strings.Contains(res.Content[0].Text, "/api/alerts") {
			t.Errorf("%s: refusal should point to the operator path, got %q", decision, res.Content[0].Text)
		}
	}
}

func TestWebhookAddRefusedWithoutEngagementOrQueue(t *testing.T) {
	store, q := newFakeWebhookStore(), &fakeApprovalQueue{decision: pgdb.ApprovalApproved}
	if res := callWebhook(t, webhookTool(store, q), context.Background(), addArgs()); !res.IsError {
		t.Errorf("unbound add must be refused, got %+v", res)
	}
	if len(q.requests) != 0 || len(store.created) != 0 {
		t.Error("unbound add must neither enqueue an approval nor create a webhook")
	}
	if res := callWebhook(t, webhookTool(store, nil), boundCtx(7), addArgs()); !res.IsError || len(store.created) != 0 {
		t.Errorf("add without an approval queue must be refused, got %+v", res)
	}
}

func TestWebhookDeleteRequiresApproval(t *testing.T) {
	hook := pgdb.AlertWebhook{ID: "h1", Name: "ops", URL: secretHook, Format: "json"}

	store, q := newFakeWebhookStore(hook), &fakeApprovalQueue{decision: pgdb.ApprovalDenied}
	res := callWebhook(t, webhookTool(store, q), boundCtx(3), map[string]interface{}{"action": "delete", "id": "h1"})
	if !res.IsError || len(store.deleted) != 0 {
		t.Fatalf("denied delete must not remove the webhook, got %+v (deleted %v)", res, store.deleted)
	}
	if got := q.requests[0]; got.Args["id"] != "h1" || got.Args["name"] != "ops" || got.Args["url"] != "https://hooks.example.com/…" ||
		got.Args["url_sha256"] != alerting.URLDigest(secretHook) || strings.Contains(got.Reason, "SECRET") {
		t.Errorf("the request must name the target with its masked URL and digest only, got %+v", got)
	}

	q.decision = pgdb.ApprovalApproved
	res = callWebhook(t, webhookTool(store, q), boundCtx(3), map[string]interface{}{"action": "delete", "id": "h1"})
	if res.IsError || len(store.deleted) != 1 {
		t.Fatalf("approved delete must remove the webhook, got %+v", res)
	}
}

func TestWebhookListMasksDestinations(t *testing.T) {
	store := newFakeWebhookStore(pgdb.AlertWebhook{ID: "h1", Name: "ops", URL: secretHook, Format: "json", Enabled: true})
	res := callWebhook(t, webhookTool(store, nil), context.Background(), map[string]interface{}{"action": "list"})
	out := res.Content[0].Text
	if strings.Contains(out, "SECRET") || !strings.Contains(out, "https://hooks.example.com/…") {
		t.Errorf("list must show only scheme+host, got %q", out)
	}
}

func TestWebhookAddRefusesInvalidTargets(t *testing.T) {
	for name, args := range map[string]map[string]interface{}{
		"udp scheme":         {"url": "udp://192.0.2.5:514"},
		"syslog as format":   {"url": "syslog+udp://192.0.2.5:514", "format": "syslog"},
		"unknown format":     {"format": "xml"},
		"discord via syslog": {"url": "syslog+tls://192.0.2.5:6514", "format": "discord"},
		"telegram":           {"url": "https://api.telegram.example.com", "format": "telegram"},
		"email":              {"url": "smtps://mail.example.com"},
		"a trust root":       {"tls_ca_pem": "-----BEGIN CERTIFICATE-----"},
		"options":            {"options": map[string]interface{}{"min_priority": "act"}},
	} {
		in := addArgs()
		for k, v := range args {
			in[k] = v
		}
		store, q := newFakeWebhookStore(), &fakeApprovalQueue{decision: pgdb.ApprovalApproved}
		res := callWebhook(t, webhookTool(store, q), boundCtx(7), in)
		if !res.IsError || !strings.Contains(res.Content[0].Text, "Webhook not added") || len(store.created) != 0 || len(q.requests) != 0 {
			t.Errorf("%s: must be refused before anything is created or asked, got %+v", name, res)
		}
	}
	store, q := newFakeWebhookStore(), &fakeApprovalQueue{decision: pgdb.ApprovalApproved}
	in := addArgs()
	in["format"] = "JSON"
	if res := callWebhook(t, webhookTool(store, q), boundCtx(7), in); res.IsError || store.created[0].Format != alerting.FormatGeneric {
		t.Errorf("legacy json must be stored as generic, got %+v %+v", res, store.created)
	}
}

func TestWebhookTestRefusesDisabledTargets(t *testing.T) {
	store := newFakeWebhookStore(pgdb.AlertWebhook{ID: "h1", Name: "pending", URL: secretHook, Format: "generic"})
	res := callWebhook(t, webhookTool(store, nil), context.Background(), map[string]interface{}{"action": "test", "id": "h1"})
	if !res.IsError || !strings.Contains(res.Content[0].Text, "disabled") {
		t.Errorf("a disabled target must not be tested, got %+v", res)
	}
}
