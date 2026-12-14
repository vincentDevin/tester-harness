package builtin

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/alerting"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

// alertCovStore wraps the in-memory fake with switchable failures.
type alertCovStore struct {
	*fakeWebhookStore
	listErr, createErr, deleteErr, enableErr error
	deleteMissing                            bool
}

func (s *alertCovStore) SetEnabled(ctx context.Context, id string, enabled bool) (bool, error) {
	if s.enableErr != nil {
		return false, s.enableErr
	}
	return s.fakeWebhookStore.SetEnabled(ctx, id, enabled)
}

func (s *alertCovStore) List(ctx context.Context) ([]pgdb.AlertWebhook, error) {
	if s.listErr != nil {
		return nil, s.listErr
	}
	return s.fakeWebhookStore.List(ctx)
}

func (s *alertCovStore) Create(ctx context.Context, id string, in pgdb.AlertWebhookInput) (*pgdb.AlertWebhook, error) {
	if s.createErr != nil {
		return nil, s.createErr
	}
	return s.fakeWebhookStore.Create(ctx, id, in)
}

func (s *alertCovStore) Delete(ctx context.Context, id string) (bool, error) {
	if s.deleteErr != nil {
		return false, s.deleteErr
	}
	if s.deleteMissing {
		return false, nil
	}
	return s.fakeWebhookStore.Delete(ctx, id)
}

func alertCovTool(store alertWebhookStore, q *fakeApprovalQueue) *alertWebhookTool {
	t := &alertWebhookTool{store: store, engagement: resolveEngagementID, timeout: time.Second, poll: time.Millisecond}
	if q != nil {
		t.approvals = q
	}
	return t
}

func TestAlertWebhookListOutput(t *testing.T) {
	t.Parallel()
	fs := newFakeWebhookStore()
	tool := alertCovTool(&alertCovStore{fakeWebhookStore: fs}, nil)
	res := callWebhook(t, tool, context.Background(), map[string]interface{}{"action": " list "})
	if res.IsError || !strings.Contains(res.Content[0].Text, "No alert webhooks configured") {
		t.Errorf("empty list = %+v", res)
	}
	fs.hooks["h1"] = pgdb.AlertWebhook{ID: "h1", Name: "ops", URL: secretHook, Format: "json", Enabled: true, MinSeverity: "high", EventTypes: []string{"finding"}, LastStatus: "200"}
	fs.hooks["h2"] = pgdb.AlertWebhook{ID: "h2", Name: "siem", URL: "udp://192.0.2.5:514", Format: "cef"}
	out := callWebhook(t, tool, context.Background(), map[string]interface{}{"action": "list"}).Content[0].Text
	for _, want := range []string{"sev>=high", "types=[finding]", "last=200", "udp://192.0.2.5:514", "sev>=-", "last=-"} {
		if !strings.Contains(out, want) {
			t.Errorf("list output missing %q:\n%s", want, out)
		}
	}
	bad := alertCovTool(&alertCovStore{fakeWebhookStore: fs, listErr: errors.New("db down")}, nil)
	if res := callWebhook(t, bad, context.Background(), map[string]interface{}{"action": "list"}); !res.IsError || !strings.Contains(res.Content[0].Text, "list failed: db down") {
		t.Errorf("list error = %+v", res)
	}
	if res := callWebhook(t, tool, context.Background(), map[string]interface{}{"action": "explode"}); !res.IsError || !strings.Contains(res.Content[0].Text, "unknown action") {
		t.Errorf("unknown action = %+v", res)
	}
}

func TestAlertWebhookAddValidationAndStoreErrors(t *testing.T) {
	t.Parallel()
	fs := newFakeWebhookStore()
	q := &fakeApprovalQueue{decision: pgdb.ApprovalApproved}
	tool := alertCovTool(&alertCovStore{fakeWebhookStore: fs}, q)

	if res := callWebhook(t, tool, boundCtx(7), map[string]interface{}{"action": "add", "name": "x"}); !res.IsError || !strings.Contains(res.Content[0].Text, "name and url are required") {
		t.Errorf("missing url = %+v", res)
	}
	args := addArgs()
	args["event_types"] = []interface{}{"finding", "scope_violation"}
	args["min_severity"] = " high "
	res := callWebhook(t, tool, boundCtx(7), args)
	if res.IsError || !strings.Contains(res.Content[0].Text, "Operator approved. Added webhook") || strings.Contains(res.Content[0].Text, "SECRET") {
		t.Fatalf("approved add = %+v", res)
	}
	in := fs.created[0]
	if in.Format != alerting.FormatGeneric || in.MinSeverity != "high" || len(in.EventTypes) != 2 || in.Enabled {
		t.Errorf("created input = %+v", in)
	}
	if got := q.requests[0].Args; got["has_secret"] != true || got["agent_reason"] != "notify the team" {
		t.Errorf("approval args = %v", got)
	}

	failing := alertCovTool(&alertCovStore{fakeWebhookStore: fs, createErr: errors.New("duplicate")}, q)
	if res := callWebhook(t, failing, boundCtx(7), addArgs()); !res.IsError || !strings.Contains(res.Content[0].Text, "add failed: duplicate") {
		t.Errorf("create error = %+v", res)
	}
	stuck := alertCovTool(&alertCovStore{fakeWebhookStore: fs, enableErr: errors.New("db down")}, q)
	if res := callWebhook(t, stuck, boundCtx(7), addArgs()); !res.IsError || !strings.Contains(res.Content[0].Text, "could not be enabled") {
		t.Errorf("enable error = %+v", res)
	}
	denied := alertCovTool(&alertCovStore{fakeWebhookStore: fs, deleteErr: errors.New("locked")}, &fakeApprovalQueue{decision: pgdb.ApprovalDenied})
	if res := callWebhook(t, denied, boundCtx(7), addArgs()); !res.IsError || !strings.Contains(res.Content[0].Text, "could not be removed and stays disabled") {
		t.Errorf("cleanup error = %+v", res)
	}
	// With no engagement lookup configured the request is attributed to nothing and refused.
	noEng := alertCovTool(&alertCovStore{fakeWebhookStore: fs}, q)
	noEng.engagement = nil
	if res := callWebhook(t, noEng, boundCtx(7), addArgs()); !res.IsError || !strings.Contains(res.Content[0].Text, "operator approval") {
		t.Errorf("no engagement func = %+v", res)
	}
}

func TestAlertWebhookDeleteEdgeCases(t *testing.T) {
	t.Parallel()
	fs := newFakeWebhookStore(pgdb.AlertWebhook{ID: "h1", Name: "ops", URL: secretHook, Format: "json"})
	q := &fakeApprovalQueue{decision: pgdb.ApprovalApproved}
	ctx := boundCtx(3)
	del := map[string]interface{}{"action": "delete", "id": "h1", "reason": "retired"}

	tool := alertCovTool(&alertCovStore{fakeWebhookStore: fs}, q)
	if res := callWebhook(t, tool, ctx, map[string]interface{}{"action": "delete"}); !res.IsError || !strings.Contains(res.Content[0].Text, "id is required") {
		t.Errorf("no id = %+v", res)
	}
	if res := callWebhook(t, tool, ctx, map[string]interface{}{"action": "delete", "id": "nope"}); !res.IsError || !strings.Contains(res.Content[0].Text, "no webhook with id nope") {
		t.Errorf("unknown id = %+v", res)
	}
	if got := len(q.requests); got != 0 {
		t.Errorf("unknown id requested approval (%d)", got)
	}
	denied := alertCovTool(&alertCovStore{fakeWebhookStore: fs}, &fakeApprovalQueue{decision: pgdb.ApprovalDenied})
	if res := callWebhook(t, denied, ctx, del); !res.IsError || !strings.Contains(res.Content[0].Text, "Webhook not deleted") {
		t.Errorf("denied = %+v", res)
	}
	if res := callWebhook(t, alertCovTool(&alertCovStore{fakeWebhookStore: fs, deleteErr: errors.New("locked")}, q), ctx, del); !res.IsError || !strings.Contains(res.Content[0].Text, "delete failed: locked") {
		t.Errorf("delete error = %+v", res)
	}
	if res := callWebhook(t, alertCovTool(&alertCovStore{fakeWebhookStore: fs, deleteMissing: true}, q), ctx, del); !res.IsError || !strings.Contains(res.Content[0].Text, "no webhook with id h1") {
		t.Errorf("raced delete = %+v", res)
	}
}

func TestAlertWebhookTestActionAgainstPostgres(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	store := pgdb.NewAlertWebhooks(pool)

	var hits atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") == "tester-harness/alerts" {
			hits.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(sink.Close)
	hook, err := store.Create(ctx, "00000000-0000-4000-8000-000000000001", pgdb.AlertWebhookInput{Name: "sink", URL: sink.URL + "/in", Format: alerting.FormatGeneric, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	disp := alerting.NewDispatcher(nil, store, alerting.Config{}, zap.NewNop())
	tool := &alertWebhookTool{store: store, dispatcher: disp, engagement: resolveEngagementID}

	if res := callWebhook(t, tool, ctx, map[string]interface{}{"action": "test"}); !res.IsError || !strings.Contains(res.Content[0].Text, "id is required for test") {
		t.Errorf("no id = %+v", res)
	}
	if res := callWebhook(t, tool, ctx, map[string]interface{}{"action": "test", "id": "00000000-0000-4000-8000-0000000000ff"}); !res.IsError || !strings.Contains(res.Content[0].Text, "webhook not found") {
		t.Errorf("unknown id = %+v", res)
	}
	res := callWebhook(t, tool, ctx, map[string]interface{}{"action": "test", "id": hook.ID})
	if res.IsError || !strings.Contains(res.Content[0].Text, `Sent a test alert to "sink"`) || strings.Contains(res.Content[0].Text, "/in") {
		t.Fatalf("test = %+v", res)
	}
	if hits.Load() != 1 {
		t.Errorf("sink received %d alerts, want 1", hits.Load())
	}
	if got, err := store.Get(ctx, hook.ID); err != nil || got.LastStatus != "200" {
		t.Errorf("delivery status = %+v %v", got, err)
	}

	if _, err := store.SetEnabled(ctx, hook.ID, false); err != nil {
		t.Fatal(err)
	}
	if res := callWebhook(t, tool, ctx, map[string]interface{}{"action": "test", "id": hook.ID}); !res.IsError || hits.Load() != 1 {
		t.Errorf("a disabled target must not be tested: %+v, %d hits", res, hits.Load())
	}
	if _, err := store.SetEnabled(ctx, hook.ID, true); err != nil {
		t.Fatal(err)
	}

	noDisp := &alertWebhookTool{store: store, engagement: resolveEngagementID}
	if res := callWebhook(t, noDisp, ctx, map[string]interface{}{"action": "test", "id": hook.ID}); !res.IsError || !strings.Contains(res.Content[0].Text, "dispatcher is unavailable") {
		t.Errorf("no dispatcher = %+v", res)
	}
	reload(disp) // a configured dispatcher reloads without a bus
}

func TestRegisterAlertWebhookTools(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerAlertWebhookTools(srv, nil, nil, nil, zap.NewNop())
	if _, _, err := srv.CallTool(context.Background(), "alert_webhooks", map[string]interface{}{"action": "list"}); err == nil {
		t.Fatal("tool must not register without a store")
	}

	pool, err := pgdb.New(context.Background(), pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	registerAlertWebhookTools(srv, pgdb.NewAlertWebhooks(pool), nil, nil, zap.NewNop())
	res, _, err := srv.CallTool(context.Background(), "alert_webhooks", map[string]interface{}{"action": "list"})
	if err != nil || res.IsError || !strings.Contains(res.Content[0].Text, "No alert webhooks configured") {
		t.Errorf("registered list = %+v %v", res, err)
	}
	if got := dash("  "); got != "-" {
		t.Errorf("dash = %q", got)
	}
}
