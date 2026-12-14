package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/signofftest"
	"tester-harness/internal/toolapi"
)

// fakeSendServer is a tool server whose tmux-send answers by the line: it
// plans, fails, is refused, is held for approval, or prints the line back.
func fakeSendServer(approvals *pgdb.Approvals) *mcp.Server {
	s := mcp.NewServer(zap.NewNop())
	text := func(s string, isErr bool) *toolapi.ToolResult {
		return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: s}}, IsError: isErr}
	}
	s.RegisterTool(toolapi.Tool{Name: mcp.ToolTmuxSend, InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, args map[string]any) (*toolapi.ToolResult, error) {
			line, _ := args["command"].(string)
			switch line {
			case "plan":
				return text("DRY RUN: planned, not executed", false), nil
			case "fail":
				return text("tmux: failed to send", true), nil
			case "refuse":
				execgate.NoteRefusal(ctx, sandbox.RuleOutOfScope)
				return text("Rules of engagement rejected this tmux-send", true), nil
			case "hold":
				id, _, _ := sandbox.AttributionFromContext(ctx)
				o := execgate.OperatorApproval{Gate: approvals, Timeout: time.Second}.Hold(ctx, execgate.ApprovalAsk{
					EngagementID: id, Tool: mcp.ToolTmuxSend, Rule: execgate.RuleInterceptAsk, Reason: "ask about it"})
				return text(o.Refusal(), !o.Approved()), nil
			}
			out, _ := json.Marshal(map[string]any{"output": "$ " + line + "\n\n"})
			return text(string(out), false), nil
		})
	return s
}

func TestTerminalSendRoute(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	approvals := pgdb.NewApprovals(f.pool)
	d := Deps{Engagements: f.eng, Bus: f.bus, Server: fakeSendServer(approvals), TerminalSends: pgdb.NewTerminalSends(f.pool),
		Redactor: redact.New(nil)}
	h := New(d).Handler()
	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "send", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/engagements/%d/terminal/engagement-%d/send", eng.ID, eng.ID)
	send := func(h http.Handler, body string) (int, map[string]any) {
		rec := call(h, http.MethodPost, path, body)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := send(h, `{"command":"export password=hunter2","by":"alice"}`)
	if code != http.StatusOK || out["output"] != "$ export password="+redact.Mask || out["command"] != "export password="+redact.Mask ||
		out["by"] != "alice" || out["enter"] != true {
		t.Fatalf("send = %d %v", code, out)
	}
	sent := f.bus.Recent(events.Filter{Type: events.TypeOperatorTerminalCommand})
	if len(sent) != 1 || sent[0].Payload["command"] != "export password="+redact.Mask || sent[0].Payload["enter"] != true {
		t.Errorf("operator_terminal_command = %+v", sent)
	}
	if code, out := send(h, `{"command":"plan","by":"alice","enter":false}`); code != http.StatusOK ||
		out["output"] != "DRY RUN: planned, not executed" || out["enter"] != false {
		t.Errorf("a planned send = %d %v", code, out)
	}
	if code, out := send(h, `{"command":"refuse","by":"alice"}`); code != http.StatusForbidden || out["rule"] != sandbox.RuleOutOfScope {
		t.Errorf("a refused send = %d %v", code, out)
	}
	if code, _ := send(h, `{"command":"fail","by":"alice"}`); code != http.StatusBadGateway {
		t.Errorf("a failed send = %d", code)
	}
	code, out = send(h, `{"command":"hold","by":"alice"}`)
	if id, _ := out["approval_id"].(float64); code != http.StatusAccepted || id == 0 || out["status"] != "pending" {
		t.Errorf("a held send = %d %v", code, out)
	}
	bare := d
	bare.Server = mcp.NewServer(zap.NewNop())
	if code, out := send(New(bare).Handler(), `{"command":"id","by":"alice"}`); code != http.StatusForbidden || out["error"] == nil {
		t.Errorf("a call the server refuses = %d %v", code, out)
	}

	done, _ := f.eng.Start(f.ctx, pgdb.Engagement{Name: "done", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if _, err := f.eng.Finish(f.ctx, done.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	signed := d
	signed.RequireOperatorSignature = true
	for name, c := range map[string]struct {
		h          http.Handler
		path, body string
		want       int
	}{
		"bad id":          {h, "/api/engagements/x/terminal/engagement-1/send", `{}`, http.StatusBadRequest},
		"broken body":     {h, path, `{`, http.StatusBadRequest},
		"foreign session": {h, fmt.Sprintf("/api/engagements/%d/terminal/agent-main/send", eng.ID), `{"command":"id","by":"a"}`, http.StatusBadRequest},
		"blank":           {h, path, `{"command":"  ","by":"a"}`, http.StatusBadRequest},
		"two lines":       {h, path, `{"command":"id\nwhoami","by":"a"}`, http.StatusBadRequest},
		"too long":        {h, path, `{"command":"` + strings.Repeat("a", maxTerminalLine+1) + `","by":"a"}`, http.StatusBadRequest},
		"no by":           {h, path, `{"command":"id"}`, http.StatusBadRequest},
		"by and envelope": {h, path, `{"command":"id","by":"a","envelope":{}}`, http.StatusBadRequest},
		"unsigned":        {New(signed).Handler(), path, `{"command":"id","by":"a"}`, http.StatusForbidden},
		"no server":       {New(Deps{Engagements: f.eng}).Handler(), path, `{"command":"id","by":"a"}`, http.StatusServiceUnavailable},
		"unknown":         {h, "/api/engagements/999999/terminal/engagement-999999/send", `{"command":"id","by":"a"}`, http.StatusNotFound},
		"finished": {h, fmt.Sprintf("/api/engagements/%d/terminal/engagement-%d/send", done.ID, done.ID), `{"command":"id","by":"a"}`,
			http.StatusConflict},
	} {
		if rec := call(c.h, http.MethodPost, c.path, c.body); rec.Code != c.want {
			t.Errorf("%s = %d %s, want %d", name, rec.Code, rec.Body, c.want)
		}
	}
}

// A signed send names its operator and sign-off, and its signature is good
// for one send.
func TestTerminalSendSigned(t *testing.T) {
	t.Parallel()
	f := newAuthzFixture(t)
	approvals := pgdb.NewApprovals(f.pool)
	d := Deps{Engagements: f.eng, Bus: f.bus, Server: fakeSendServer(approvals), TerminalSends: pgdb.NewTerminalSends(f.pool),
		RequireOperatorSignature: true}
	h := New(d).Handler()
	alice, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(f.pool), "alice", 1)
	eng, err := f.eng.Start(f.ctx, pgdb.Engagement{Name: "signed-send", Target: "app.example.com", Status: pgdb.EngagementInProgress})
	if err != nil {
		t.Fatal(err)
	}
	path := fmt.Sprintf("/api/engagements/%d/terminal/engagement-%d-recon/send", eng.ID, eng.ID)

	rec := call(h, http.MethodPost, path+"/prepare", `{"operator":"alice","key_id":"`+keyID+`","command":"id"}`)
	var p map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &p); rec.Code != http.StatusOK || err != nil || !strings.Contains(p["summary"], "engagement-") {
		t.Fatalf("prepare = %d %s", rec.Code, rec.Body)
	}
	stmt, _ := base64.StdEncoding.DecodeString(p["statement"])
	env, _ := json.Marshal(signofftest.Sign(t, priv, stmt))
	if rec := call(h, http.MethodPost, path, `{"command":"whoami","envelope":`+string(env)+`}`); rec.Code != http.StatusConflict {
		t.Errorf("a line other than the signed one = %d %s", rec.Code, rec.Body)
	}
	rec = call(h, http.MethodPost, path, `{"command":"id","envelope":`+string(env)+`}`)
	var out map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != http.StatusOK || err != nil || out["by"] != "alice" || out["signoff_id"] == nil {
		t.Fatalf("signed send = %d %s", rec.Code, rec.Body)
	}
	if rec := call(h, http.MethodPost, path, `{"command":"id","envelope":`+string(env)+`}`); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "already used") {
		t.Errorf("a replayed signature = %d %s", rec.Code, rec.Body)
	}

	// Held, the request names its sender, so they cannot decide it where
	// duties are separated.
	rec = call(h, http.MethodPost, path+"/prepare", `{"operator":"alice","key_id":"`+keyID+`","command":"hold"}`)
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	stmt, _ = base64.StdEncoding.DecodeString(p["statement"])
	env, _ = json.Marshal(signofftest.Sign(t, priv, stmt))
	rec = call(h, http.MethodPost, path, `{"command":"hold","envelope":`+string(env)+`}`)
	if err := json.Unmarshal(rec.Body.Bytes(), &out); rec.Code != http.StatusAccepted || err != nil {
		t.Fatalf("a held signed send = %d %s", rec.Code, rec.Body)
	}
	held, err := approvals.Get(f.ctx, int64(out["approval_id"].(float64)))
	if err != nil || held.RequestedByOperatorID == nil || *held.RequestedByOperatorID != alice.ID {
		t.Errorf("held request = %+v, %v", held, err)
	}

	for name, c := range map[string]struct {
		h          http.Handler
		path, body string
		want       int
	}{
		"bad id":          {h, "/api/engagements/x/terminal/engagement-1/send/prepare", `{}`, http.StatusBadRequest},
		"broken body":     {h, path + "/prepare", `{`, http.StatusBadRequest},
		"foreign session": {h, fmt.Sprintf("/api/engagements/%d/terminal/agent-main/send/prepare", eng.ID), `{"command":"id"}`, http.StatusBadRequest},
		"two lines":       {h, path + "/prepare", `{"command":"id\nid"}`, http.StatusBadRequest},
		"unknown key":     {h, path + "/prepare", `{"operator":"alice","key_id":"nope","command":"id"}`, http.StatusForbidden},
		"no Postgres":     {New(Deps{}).Handler(), path + "/prepare", `{"command":"id"}`, http.StatusServiceUnavailable},
	} {
		if rec := call(c.h, http.MethodPost, c.path, c.body); rec.Code != c.want {
			t.Errorf("prepare, %s = %d %s, want %d", name, rec.Code, rec.Body, c.want)
		}
	}
}
