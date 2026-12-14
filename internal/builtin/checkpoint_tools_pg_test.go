package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

func TestCheckpointTools(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "ask", Target: "app.example.com", Scope: []byte(`{"hostnames":["app.example.com"]}`)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := engs.Start(ctx, pgdb.Engagement{Name: "other", Target: "other.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	store := pgdb.NewCheckpoints(pool)
	srv := mcp.NewServer(zap.NewNop())
	bus := &captureBus{}
	registerCheckpointTools(checkpointDeps{server: srv, checkpoints: store, engagements: engs, redactor: redact.New(nil), bus: bus, logger: zap.NewNop()})
	registerCheckpointTools(checkpointDeps{})

	b := sandbox.NewBinding()
	sandbox.BindTo(b, eng.ID, eng.TargetIDString(), eng.Target, eng.BindState())
	bound := sandbox.WithBinder(ctx, b)
	call := func(ctx context.Context, tool string, args map[string]any) (map[string]any, string, bool) {
		t.Helper()
		res, _, err := srv.CallTool(ctx, tool, args)
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		var out map[string]any
		_ = json.Unmarshal([]byte(res.Content[0].Text), &out)
		return out, res.Content[0].Text, res.IsError
	}

	q, _, isErr := call(bound, mcp.ToolAskOperator, map[string]any{"title": "Scope", "question": "Is staging in scope? api_key=sk-live-123",
		"options": []any{"yes", " ", "no"}})
	if isErr || q["status"] != "open" || q["kind"] != "question" || strings.Contains(q["question"].(string), "sk-live-123") {
		t.Fatalf("ask = %v", q)
	}
	if held, _ := b.Hold(); held {
		t.Error("a non-blocking question held the engagement")
	}
	qid := int64(q["checkpoint_id"].(float64))

	cp, _, _ := call(bound, mcp.ToolAskOperator, map[string]any{"title": "Pivot", "question": "Go after the database?",
		"context": map[string]any{"findings": 4, "password": "hunter2"}, "blocking": true})
	cpid := int64(cp["checkpoint_id"].(float64))
	if held, why := b.Hold(); !held || !strings.Contains(why, "checkpoint #") || !strings.Contains(cp["message"].(string), "held") {
		t.Errorf("a blocking checkpoint = held %v (%q), %v", held, why, cp)
	}
	if stored, _ := store.Get(ctx, cpid); stored.Context["password"] == "hunter2" {
		t.Error("the snapshot was stored unmasked")
	}

	// A quick answer comes back in the same call.
	go func() {
		time.Sleep(300 * time.Millisecond)
		_, _ = pool.Exec(ctx, `UPDATE harness.operator_checkpoints SET status = 'answered', answer = 'staging is out', answered_by = 'alice'
			WHERE id = $1`, qid)
	}()
	waited, _, _ := call(bound, mcp.ToolAskOperator, map[string]any{"title": "Again", "question": "Ping", "wait_seconds": 1})
	if waited["status"] != "open" {
		t.Errorf("an unanswered wait = %v", waited)
	}
	got, _, _ := call(bound, mcp.ToolGetCheckpoint, map[string]any{"id": qid})
	if got["status"] != "answered" || got["answer"] != "staging is out" || got["answered_by"] != "alice" {
		t.Errorf("get answered = %v", got)
	}
	ans := awaitAnswer(ctx, store, pgdb.Checkpoint{ID: qid, Status: pgdb.CheckpointOpen}, time.Second)
	if ans.Status != pgdb.CheckpointAnswered {
		t.Errorf("awaitAnswer = %+v", ans)
	}

	list, _, _ := call(bound, mcp.ToolListCheckpoints, map[string]any{"status": "open"})
	if list["count"] != float64(2) {
		t.Errorf("open checkpoints = %v", list)
	}
	w, _, isErr := call(bound, mcp.ToolWithdrawCheckpoint, map[string]any{"id": cpid})
	if isErr || w["status"] != "withdrawn" {
		t.Fatalf("withdraw = %v", w)
	}
	if held, _ := b.Hold(); held {
		t.Error("withdrawing the blocking checkpoint left the engagement held")
	}
	if _, text, isErr := call(bound, mcp.ToolWithdrawCheckpoint, map[string]any{"id": cpid}); !isErr || !strings.Contains(text, "no longer open") {
		t.Errorf("withdraw twice = %s", text)
	}
	byType := map[string]int{}
	for _, ev := range bus.events {
		byType[ev.Type]++
	}
	if byType[events.TypeCheckpointOpened] != 3 || byType[events.TypeCheckpointWithdrawn] != 1 {
		t.Errorf("events = %v", byType)
	}

	otherCP, err := store.Open(ctx, pgdb.OpenCheckpointInput{EngagementID: other.ID, Title: "t", Question: "q"})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		ctx  context.Context
		tool string
		args map[string]any
		want string
	}{
		"ask unbound":          {ctx, mcp.ToolAskOperator, map[string]any{"title": "t", "question": "q"}, "No engagement"},
		"ask without question": {bound, mcp.ToolAskOperator, map[string]any{"title": "t"}, "not raised"},
		"get another's":        {bound, mcp.ToolGetCheckpoint, map[string]any{"id": otherCP.ID}, "not one of this engagement's"},
		"get bad id":           {bound, mcp.ToolGetCheckpoint, map[string]any{"id": "x"}, "positive integer"},
		"get unbound":          {ctx, mcp.ToolGetCheckpoint, map[string]any{"id": 1}, "No engagement"},
		"list unbound":         {ctx, mcp.ToolListCheckpoints, nil, "No engagement"},
		"withdraw another's":   {bound, mcp.ToolWithdrawCheckpoint, map[string]any{"id": otherCP.ID}, "not one of this engagement's"},
	} {
		if _, text, isErr := call(tc.ctx, tc.tool, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("%s = %s, want %q", name, text, tc.want)
		}
	}

	bare := mcp.NewServer(zap.NewNop())
	registerCheckpointTools(checkpointDeps{server: bare, logger: zap.NewNop()})
	for _, tool := range []string{mcp.ToolAskOperator, mcp.ToolListCheckpoints, mcp.ToolGetCheckpoint} {
		res, _, _ := bare.CallTool(bound, tool, map[string]any{"title": "t", "question": "q", "id": 1})
		if !res.IsError || !strings.Contains(res.Content[0].Text, "require Postgres") {
			t.Errorf("%s without Postgres = %s", tool, res.Content[0].Text)
		}
	}
	rebindEngagement(ctx, checkpointDeps{server: srv, engagements: engs, logger: zap.NewNop()}, 1<<40)
}
