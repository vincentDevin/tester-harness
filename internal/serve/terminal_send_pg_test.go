package serve

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/intercept"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/testkit/signofftest"
)

// An operator's command line goes through the gate an agent's tmux-send does:
// the same rules refuse it, a held one answers with its approval request and
// runs once approved, and every send is recorded before it runs.
func TestOperatorTerminalSend(t *testing.T) {
	dsn := pgtest.Acquire(t)
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	t.Setenv("SANDBOX_PER_ENGAGEMENT", "false")
	base, state := fakeDocker(t)
	fakeDockerSet(t, state, "tmux", "$ id\nuid=0(root)\n")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfg := fmt.Sprintf("database:\n  dsn: %q\nsandbox:\n  enabled: true\n  container_name: %s\n  docker_bin: %q\n  docker_host: %q\n",
		dsn, base.ContainerName, base.DockerBin, base.DockerHost)
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	h, err := Setup(context.Background(), cfgPath)
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	start := func(status string) pgdb.Engagement {
		e, err := engs.Start(ctx, pgdb.Engagement{Name: "terminal-" + status, Target: "app.example.com", Status: status,
			Scope: json.RawMessage(`{"hostnames":["app.example.com"]}`)})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	eng := start(pgdb.EngagementInProgress)
	_, keyID, priv := signofftest.Operator(t, pgdb.NewOperators(pool), "alice", 1)
	sendSeq := 0
	send := func(e pgdb.Engagement, line string) (int, map[string]any) {
		t.Helper()
		sendSeq++
		session := fmt.Sprintf("engagement-%d", e.ID)
		prep := fmt.Sprintf("/api/engagements/%d/terminal/%s/send/prepare", e.ID, session)
		prepBody, _ := json.Marshal(map[string]any{"operator": "alice", "key_id": keyID, "command": line,
			"attestation": fmt.Sprintf("test send %d", sendSeq)})
		rec := httptest.NewRecorder()
		h.API.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, prep, strings.NewReader(string(prepBody))))
		if rec.Code != http.StatusOK {
			t.Fatalf("prepare send %q = %d %s", line, rec.Code, rec.Body)
		}
		var prepared struct {
			Statement string `json:"statement"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &prepared); err != nil {
			t.Fatal(err)
		}
		stmt, err := base64.StdEncoding.DecodeString(prepared.Statement)
		if err != nil {
			t.Fatal(err)
		}
		env := signofftest.Sign(t, priv, stmt)
		body, _ := json.Marshal(map[string]any{"command": line, "envelope": env})
		path := fmt.Sprintf("/api/engagements/%d/terminal/%s/send", e.ID, session)
		rec = httptest.NewRecorder()
		h.API.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(body))))
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	code, out := send(eng, "id")
	if code != http.StatusOK || out["output"] != "$ id\nuid=0(root)" || out["by"] != "alice" {
		t.Fatalf("send = %d %v", code, out)
	}
	// The call's admission is written before it runs and its result after,
	// on the telemetry path: wait for the result.
	if !eventually(func() bool {
		var n int
		err := pool.QueryRow(ctx, `SELECT count(*) FROM harness.activity_events WHERE engagement_id = $1 AND event_type = $2
			AND source = $3 AND tool_name = $4 AND status = 'completed'`, eng.ID, events.TypeToolCall, mcp.ExecSourceOperator, mcp.ToolTmuxSend).Scan(&n)
		return err == nil && n == 1
	}) {
		t.Error("the send was not recorded as a completed operator tool call")
	}
	var by, line string
	if err := pool.QueryRow(ctx, `SELECT payload->>'by', payload->>'line_sha256' FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type = $2`, eng.ID, events.TypeOperatorTerminalCommand).Scan(&by, &line); err != nil ||
		by != "alice" || len(line) != 64 {
		t.Errorf("operator_terminal_command: by %q sha %q, %v", by, line, err)
	}

	rules := pgdb.NewInterceptRules(pool)
	for _, r := range []intercept.Rule{
		{Name: "no netcat", MatchType: intercept.MatchRegex, Pattern: `^nc\b`, Action: intercept.Deny},
		{Name: "ask sqlmap", MatchType: intercept.MatchRegex, Pattern: `^sqlmap\b`, Action: intercept.Ask},
	} {
		r.Enabled, r.EngagementID = true, &eng.ID
		if _, err := rules.Create(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	for line, rule := range map[string]string{
		"curl http://203.0.113.9/": sandbox.RuleOutOfScope,
		"nc app.example.com 80":    execgate.RuleInterceptDeny,
	} {
		if code, out := send(eng, line); code != http.StatusForbidden || out["rule"] != rule {
			t.Errorf("%s = %d %v, want refused by %s", line, code, out, rule)
		}
	}

	// Held for approval: 202 with the request, and it runs once approved.
	code, out = send(eng, "sqlmap -u http://app.example.com/")
	approvalID, _ := out["approval_id"].(float64)
	if code != http.StatusAccepted || approvalID == 0 || out["status"] != "pending" {
		t.Fatalf("held send = %d %v", code, out)
	}
	if _, err := pgdb.NewApprovals(pool).Decide(ctx, int64(approvalID), true, "bob", ""); err != nil {
		t.Fatal(err)
	}
	enters := fmt.Sprintf("send-keys -t engagement-%d Enter", eng.ID)
	if !eventually(func() bool { return len(callsMatching(fakeDockerCalls(t, state), enters)) == 2 }) ||
		len(callsMatching(fakeDockerCalls(t, state), "-l -- sqlmap")) != 1 {
		t.Error("the approved send did not run")
	}

	if _, err := engs.Hold(ctx, eng.ID, "paused", "carol", nil); err != nil {
		t.Fatal(err)
	}
	if code, out := send(eng, "id"); code != http.StatusForbidden || out["rule"] != execgate.RuleEngagementOnHold {
		t.Errorf("on hold = %d %v", code, out)
	}
	if code, out := send(start(pgdb.EngagementPlanned), "id"); code != http.StatusForbidden || out["rule"] != execgate.RuleRoEUnsigned {
		t.Errorf("unsigned RoE = %d %v", code, out)
	}
	done := start(pgdb.EngagementInProgress)
	if _, err := engs.Finish(ctx, done.ID, "complete", nil); err != nil {
		t.Fatal(err)
	}
	if code, _ := send(done, "id"); code != http.StatusConflict {
		t.Errorf("a finished engagement = %d", code)
	}

	// Every send to the engagement was recorded, refused or not; only what
	// ran reached tmux.
	if n := countEvents(t, pool, eng.ID, events.TypeOperatorTerminalCommand, events.SourceOperator); n != 5 {
		t.Errorf("%d sends recorded, want 5", n)
	}
	if got := callsMatching(fakeDockerCalls(t, state), "send-keys"); len(got) != 4 {
		t.Errorf("tmux send-keys calls = %d, want 4 (id and sqlmap, each a line and Enter): %v", len(got), got)
	}
}

// eventually polls cond for up to 20 seconds.
func eventually(cond func() bool) bool {
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if cond() {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
	}
}

func countEvents(t *testing.T, pool *pgdb.Pool, engagementID int64, typ, source string) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), `SELECT count(*) FROM harness.activity_events
		WHERE engagement_id = $1 AND event_type = $2 AND source = $3`, engagementID, typ, source).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
