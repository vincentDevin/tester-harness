package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

// covABus records published events.
type covABus struct {
	mu  sync.Mutex
	evs []events.ActivityEvent
}

func (b *covABus) Publish(ev events.ActivityEvent) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.evs = append(b.evs, ev)
}

func (b *covABus) Subscribe(events.Filter) (<-chan events.ActivityEvent, func()) {
	return make(chan events.ActivityEvent), func() {}
}

func (b *covABus) Recent(events.Filter) []events.ActivityEvent { return nil }

func (b *covABus) ofType(typ string) []events.ActivityEvent {
	b.mu.Lock()
	defer b.mu.Unlock()
	var out []events.ActivityEvent
	for _, ev := range b.evs {
		if ev.Type == typ {
			out = append(out, ev)
		}
	}
	return out
}

func covADSN(t *testing.T) string {
	t.Helper()
	return pgtest.Acquire(t)
}

func covAPool(t *testing.T) *pgdb.Pool {
	t.Helper()
	pool, err := pgdb.New(context.Background(), covADSN(t), zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	return pool
}

// covACall runs a tool and returns its first text item and error flag.
//
//nolint:revive // test helper takes *testing.T and the server fixture before context
func covACall(t *testing.T, srv *mcp.Server, ctx context.Context, tool string, args map[string]any) (string, bool) {
	t.Helper()
	res, _, err := srv.CallTool(ctx, tool, args)
	if err != nil {
		t.Fatalf("%s: %v", tool, err)
	}
	if len(res.Content) == 0 {
		t.Fatalf("%s: empty result", tool)
	}
	return res.Content[0].Text, res.IsError
}

// covAOK runs a tool that must succeed and decodes its JSON object.
//
//nolint:revive // test helper takes *testing.T and the server fixture before context
func covAOK(t *testing.T, srv *mcp.Server, ctx context.Context, tool string, args map[string]any) map[string]any {
	t.Helper()
	text, isErr := covACall(t, srv, ctx, tool, args)
	if isErr {
		t.Fatalf("%s: %s", tool, text)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(text), &out); err != nil {
		t.Fatalf("%s: decode %q: %v", tool, text, err)
	}
	return out
}

func covAEngagements(pool *pgdb.Pool) *pgdb.Engagements {
	e := pgdb.NewEngagements(pool)
	e.SetTargets(pgdb.NewTargets(pool))
	return e
}

// covABound starts an engagement and returns a context bound to it.
func covABound(t *testing.T, pool *pgdb.Pool, name, target, scope string) (context.Context, pgdb.Engagement) {
	t.Helper()
	eng, err := covAEngagements(pool).Start(context.Background(), pgdb.Engagement{Name: name, Target: target, Scope: []byte(scope)})
	if err != nil {
		t.Fatalf("start %s: %v", name, err)
	}
	ctx, err := sandbox.BindEngagement(context.Background(), eng.ID, eng.TargetIDString(), eng.Target, eng.Scope, sandbox.EngagementState{})
	if err != nil {
		t.Fatalf("bind %s: %v", name, err)
	}
	return ctx, eng
}

func TestEngagementToolsWithoutPostgres(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, nil, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	ctx := context.Background()
	for _, tool := range []string{
		mcp.ToolStartEngagement, mcp.ToolFinishEngagement, mcp.ToolGetEngagement, mcp.ToolEngagementOutcome, mcp.ToolLinkFindings,
		mcp.ToolDiffEngagements, mcp.ToolEngagementHistory, mcp.ToolTraverseKillChain, mcp.ToolSetEngagementOpsec,
		mcp.ToolListAuthorizations,
	} {
		text, isErr := covACall(t, srv, ctx, tool, map[string]any{})
		if !isErr || !strings.Contains(text, "Postgres") {
			t.Errorf("%s without a store = %v %q, want a Postgres refusal", tool, isErr, text)
		}
	}
}

func TestStartEngagementAuthorizationAndBinding(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	bus := &covABus{}
	sessions := pgdb.NewMCPSessions(pool)
	auths := pgdb.NewAuthorizations(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, sessions, pool, bus,
		func(role string) []string {
			if role == "analyst" {
				return []string{mcp.ToolGetEngagement, mcp.ToolStartEngagement}
			}
			return nil
		}, auths, true, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	ctx := context.Background()

	start := func(ctx context.Context, args map[string]any) (string, bool) {
		return covACall(t, srv, ctx, mcp.ToolStartEngagement, args)
	}
	base := func(extra map[string]any) map[string]any {
		a := map[string]any{"name": "ex", "target": "app.example.com"}
		for k, v := range extra {
			a[k] = v
		}
		return a
	}

	if text, isErr := start(ctx, base(nil)); !isErr || !strings.Contains(text, "signed client authorization") {
		t.Fatalf("missing authorization = %v %q", isErr, text)
	}
	for _, id := range []any{0, -3, "abc", true} {
		if text, isErr := start(ctx, base(map[string]any{"authorization_id": id})); !isErr || !strings.Contains(text, "positive integer") {
			t.Errorf("authorization_id %v = %v %q", id, isErr, text)
		}
	}
	if text, isErr := start(ctx, base(map[string]any{"authorization_id": 424242})); !isErr || !strings.Contains(text, "could not be loaded") {
		t.Errorf("unknown authorization = %v %q", isErr, text)
	}

	past := time.Now().Add(-48 * time.Hour)
	expired, _, err := auths.Create(ctx, pgdb.CreateAuthorizationInput{
		Title: "expired", ClientName: "Example Corp", Document: []byte("expired"), AttestedBy: "operator", ValidUntil: &past,
	})
	if err != nil {
		t.Fatal(err)
	}
	if text, isErr := start(ctx, base(map[string]any{"authorization_id": expired.ID})); !isErr || !strings.Contains(text, "does not cover") || !strings.Contains(text, "unauthorized work") {
		t.Errorf("expired authorization = %v %q", isErr, text)
	}
	good, _, err := auths.Create(ctx, pgdb.CreateAuthorizationInput{Title: "signed", ClientName: "Example Corp", Document: []byte("signed"), AttestedBy: "operator"})
	if err != nil {
		t.Fatal(err)
	}

	conn := srv.GatewayConnection(mcp.ClientIdentity{Key: "analyst-client"}, "")
	if err := sessions.Insert(ctx, pgdb.MCPSessionInsert{ID: conn.ID, Transport: "gateway"}); err != nil {
		t.Fatal(err)
	}
	binding := sandbox.NewBinding()
	bctx := sandbox.WithBinder(mcp.WithConnection(ctx, conn), binding)

	text, isErr := start(bctx, base(map[string]any{
		"authorization_id": float64(good.ID),
		"role_id":          "analyst",
		"scope":            map[string]any{"hostnames": []any{"app.example.com"}},
	}))
	if isErr {
		t.Fatalf("authorized start: %s", text)
	}
	var started map[string]any
	mustJSONInto(t, text, &started)
	engID := int64(started["id"].(float64))
	if started["scope_enforced"] != true || started["status"] != pgdb.EngagementInProgress {
		t.Errorf("started = %v, want an enforced in_progress engagement", started)
	}
	if gotID, _, _ := binding.Snapshot(); gotID != engID {
		t.Errorf("binder holds engagement %d, want %d", gotID, engID)
	}
	if acl, bound := conn.ToolACLIfBound(); !bound || len(acl) != 2 {
		t.Errorf("tool ACL = %v (bound %v), want the analyst role's two tools", acl, bound)
	}
	rows, err := sessions.List(ctx, true, 10, 0)
	if err != nil || len(rows) != 1 || rows[0].EngagementID != engID {
		t.Errorf("persisted session binding = %+v (%v), want engagement %d", rows, err, engID)
	}
	evs := bus.ofType(events.TypeEngagementStarted)
	if len(evs) != 1 || evs[0].EngagementID != engID || evs[0].Source != events.SourceMCPExternal || evs[0].Payload["scope_enforced"] != true {
		t.Errorf("engagement_started events = %+v", evs)
	}

	// An unknown role leaves the connection's ACL alone; a bad scope shape starts unenforced.
	conn2 := srv.GatewayConnection(mcp.ClientIdentity{Key: "other-client"}, "")
	text, isErr = start(mcp.WithConnection(ctx, conn2), base(map[string]any{
		"authorization_id": good.ID, "role_id": "unknown", "scope": map[string]any{"cidrs": "not-a-list"},
	}))
	if isErr || !strings.Contains(text, `"scope_enforced": false`) {
		t.Errorf("unparseable scope start = %v %q", isErr, text)
	}
	if _, bound := conn2.ToolACLIfBound(); bound {
		t.Error("an unknown role must not bind an ACL")
	}

	if text, isErr := start(ctx, base(map[string]any{"authorization_id": good.ID, "name": "  "})); !isErr || !strings.Contains(text, "Failed to start engagement") {
		t.Errorf("blank name = %v %q", isErr, text)
	}
}

func TestStartEngagementAuthorizationNeedsStore(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	text, isErr := covACall(t, srv, context.Background(), mcp.ToolStartEngagement,
		map[string]any{"name": "ex", "target": "app.example.com", "authorization_id": 1})
	if !isErr || !strings.Contains(text, "cannot record authorizations") {
		t.Errorf("authorization without a store = %v %q", isErr, text)
	}
	// Without a binder the engagement still starts, unbound.
	if text, isErr := covACall(t, srv, context.Background(), mcp.ToolStartEngagement, map[string]any{"name": "ex", "target": "app.example.com"}); isErr {
		t.Errorf("unbound start: %s", text)
	}
}

func TestStartEngagementPlannedSeedsRoEDraft(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, true, execgate.OperatorApproval{}, nil, zap.NewNop())
	roes := pgdb.NewRoEs(pool)
	ctx := context.Background()

	binding := sandbox.NewBinding()
	conn := srv.GatewayConnection(mcp.ClientIdentity{Key: "c1"}, "")
	out := covAOK(t, srv, sandbox.WithBinder(mcp.WithConnection(ctx, conn), binding),
		mcp.ToolStartEngagement, map[string]any{
			"name": "planned", "target": "app.example.com",
			"scope": map[string]any{"hostnames": []any{"app.example.com"}},
		})
	if out["status"] != pgdb.EngagementPlanned || !strings.Contains(out["message"].(string), "propose_roe") {
		t.Errorf("planned start = %v", out)
	}
	id := int64(out["id"].(float64))
	draft, err := roes.Draft(ctx, id)
	if err != nil || !strings.Contains(string(draft.Document), "app.example.com") || draft.DraftedBy != "agent:"+conn.ID {
		t.Errorf("seeded draft = %+v (%v), want the start scope drafted by the connection", draft, err)
	}
	if !binding.Planned() {
		t.Error("the binding must be planned")
	}

	// No scope: an empty draft is opened for the agent to complete.
	out = covAOK(t, srv, ctx, mcp.ToolStartEngagement, map[string]any{"name": "planned-empty", "target": "empty.example.com"})
	draft, err = roes.Draft(ctx, int64(out["id"].(float64)))
	if err != nil || strings.Contains(string(draft.Document), "scope") || draft.DraftedBy != "agent" {
		t.Errorf("empty draft = %+v (%v)", draft, err)
	}

	// A scope the strict RoE format refuses leaves no draft but the engagement still starts.
	out = covAOK(t, srv, ctx, mcp.ToolStartEngagement, map[string]any{
		"name": "planned-bad", "target": "bad.example.com", "scope": map[string]any{"bogus_field": true},
	})
	if _, err := roes.Draft(ctx, int64(out["id"].(float64))); err == nil {
		t.Error("a refused scope must leave no draft")
	}
}

func TestFinishEngagementCleansUp(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	bus := &covABus{}
	sessions := pgdb.NewMCPSessions(pool)
	var released []int64
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, sessions, pool, bus, nil, nil, false, false, execgate.OperatorApproval{},
		func(_ context.Context, id int64) { released = append(released, id) }, zap.NewNop())
	ctx := context.Background()

	for _, tc := range []struct {
		args map[string]any
		want string
	}{
		{map[string]any{}, "Missing or invalid"},
		{map[string]any{"id": 1, "status": "bogus"}, "invalid status"},
		{map[string]any{"id": 987654}, ""},
	} {
		if text, isErr := covACall(t, srv, ctx, mcp.ToolFinishEngagement, tc.args); !isErr || !strings.Contains(text, tc.want) {
			t.Errorf("finish %v = %v %q, want error containing %q", tc.args, isErr, text, tc.want)
		}
	}

	conn := srv.GatewayConnection(mcp.ClientIdentity{Key: "fin"}, "")
	if err := sessions.Insert(ctx, pgdb.MCPSessionInsert{ID: conn.ID, Transport: "gateway"}); err != nil {
		t.Fatal(err)
	}
	binding := sandbox.NewBinding()
	bctx := sandbox.WithBinder(mcp.WithConnection(ctx, conn), binding)
	started := covAOK(t, srv, bctx, mcp.ToolStartEngagement, map[string]any{"name": "fin", "target": "fin.example.com"})
	id := int64(started["id"].(float64))
	if rows, _ := sessions.List(ctx, true, 10, 0); len(rows) != 1 || rows[0].EngagementID != id {
		t.Fatalf("session binding before finish = %+v", rows)
	}

	jobs := pgdb.NewScheduledJobs(pool)
	job, err := jobs.Create(ctx, pgdb.ScheduledJob{Name: "sweep", EngagementID: &id, Kind: pgdb.JobKindDiscovery, Cron: "0 * * * *", Enabled: true})
	if err != nil {
		t.Fatal(err)
	}

	out := covAOK(t, srv, bctx, mcp.ToolFinishEngagement, map[string]any{"id": id, "status": "aborted", "notes": "closing note"})
	if out["status"] != "aborted" || !strings.Contains(out["notes"].(string), "closing note") || out["finished_at"] == nil {
		t.Errorf("finished = %v", out)
	}
	if got, _, _ := binding.Snapshot(); got != 0 {
		t.Errorf("binding still holds engagement %d after finish", got)
	}
	if len(released) != 1 || released[0] != id {
		t.Errorf("released sandboxes = %v, want [%d]", released, id)
	}
	if rows, _ := sessions.List(ctx, true, 10, 0); len(rows) != 1 || rows[0].EngagementID != 0 {
		t.Errorf("session binding after finish = %+v, want cleared", rows)
	}
	if got, err := jobs.Get(ctx, job.ID); err != nil || got.Enabled {
		t.Errorf("scheduled job after finish = %+v (%v), want disabled", got, err)
	}
	evs := bus.ofType(events.TypeEngagementFinished)
	if len(evs) != 1 || evs[0].Payload["status"] != "aborted" || evs[0].Payload["finished_at"] == nil {
		t.Errorf("engagement_finished events = %+v", evs)
	}
}

func TestEngagementReadToolsAndKillChain(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	bus := &covABus{}
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, bus, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	ctx := context.Background()
	engs := covAEngagements(pool)

	bctx, eng := covABound(t, pool, "chain", "chain.example.com", `{}`)
	record := func(title string) int64 {
		t.Helper()
		id, _, err := engs.RecordFinding(ctx, pgdb.RecordFindingInput{
			EngagementID: eng.ID, TargetID: eng.TargetID, Title: title, Severity: "HIGH",
			Fingerprint: findingFingerprint(title, "chain.example.com", ""),
		})
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	a, b := record("foothold"), record("escalation")
	_ = bctx

	// get_engagement
	if text, isErr := covACall(t, srv, ctx, mcp.ToolGetEngagement, map[string]any{}); !isErr || !strings.Contains(text, "Missing or invalid") {
		t.Errorf("get without id = %v %q", isErr, text)
	}
	if _, isErr := covACall(t, srv, ctx, mcp.ToolGetEngagement, map[string]any{"id": 987654}); !isErr {
		t.Error("get of an unknown engagement must fail")
	}
	got := covAOK(t, srv, ctx, mcp.ToolGetEngagement, map[string]any{"id": eng.ID})
	if got["target_id"] == nil || got["target"] != "chain.example.com" {
		t.Errorf("get = %v", got)
	}

	// link_findings
	if text, isErr := covACall(t, srv, ctx, mcp.ToolLinkFindings, map[string]any{"engagement_id": eng.ID}); !isErr || !strings.Contains(text, "required integers") {
		t.Errorf("link without ids = %v %q", isErr, text)
	}
	if text, isErr := covACall(t, srv, ctx, mcp.ToolLinkFindings, map[string]any{
		"engagement_id": eng.ID, "from_finding_id": a, "to_finding_id": 987654, "relation": "enables",
	}); !isErr || !strings.Contains(text, "must exist in engagement") {
		t.Errorf("link to a missing finding = %v %q", isErr, text)
	}
	link := covAOK(t, srv, ctx, mcp.ToolLinkFindings, map[string]any{
		"engagement_id": eng.ID, "from_finding_id": a, "to_finding_id": b, "relation": "escalates_via", "notes": "token reuse",
	})
	if link["relation"] != "escalates_via" || !strings.Contains(link["message"].(string), "escalates_via") {
		t.Errorf("link = %v", link)
	}
	if evs := bus.ofType(events.TypeFindingLinked); len(evs) != 1 || evs[0].Source != events.SourceAgent || evs[0].Payload["relation"] != "escalates_via" {
		t.Errorf("finding_linked events = %+v", evs)
	}

	// traverse_kill_chain
	if text, isErr := covACall(t, srv, ctx, mcp.ToolTraverseKillChain, map[string]any{}); !isErr || !strings.Contains(text, "Missing or invalid") {
		t.Errorf("traverse without id = %v %q", isErr, text)
	}
	tr := covAOK(t, srv, ctx, mcp.ToolTraverseKillChain, map[string]any{"from_finding_id": a, "max_depth": 3})
	if tr["count"] == nil || tr["count"].(float64) < 1 || tr["max_depth"].(float64) != 3 {
		t.Errorf("traverse = %v", tr)
	}
	if tr := covAOK(t, srv, ctx, mcp.ToolTraverseKillChain, map[string]any{"from_finding_id": a}); tr["max_depth"].(float64) != 0 {
		t.Errorf("default depth = %v", tr["max_depth"])
	}

	// engagement_history
	if text, isErr := covACall(t, srv, ctx, mcp.ToolEngagementHistory, map[string]any{"target": " "}); !isErr || !strings.Contains(text, "Missing `target`") {
		t.Errorf("history without target = %v %q", isErr, text)
	}
	eng2, err := engs.Start(ctx, pgdb.Engagement{Name: "chain-2", Target: "chain.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	hist := covAOK(t, srv, ctx, mcp.ToolEngagementHistory, map[string]any{"target": "chain.example.com"})
	if hist["count"].(float64) != 2 {
		t.Errorf("history = %v, want both engagements", hist)
	}
	hist = covAOK(t, srv, ctx, mcp.ToolEngagementHistory, map[string]any{"target": "chain.example.com", "limit": 1})
	rows := hist["engagements"].([]any)
	if len(rows) != 1 || int64(rows[0].(map[string]any)["id"].(float64)) != eng2.ID {
		t.Errorf("limited history = %v, want the newest engagement", hist)
	}

	// diff_engagements
	if text, isErr := covACall(t, srv, ctx, mcp.ToolDiffEngagements, map[string]any{"baseline_engagement_id": eng.ID}); !isErr || !strings.Contains(text, "required integers") {
		t.Errorf("diff without ids = %v %q", isErr, text)
	}
	diff := covAOK(t, srv, ctx, mcp.ToolDiffEngagements, map[string]any{"baseline_engagement_id": eng.ID, "current_engagement_id": eng2.ID})
	if len(diff) == 0 {
		t.Error("diff returned nothing")
	}
}

// Not parallel: it sets a process environment variable.
func TestEngagementOpsecGlobalOverrideNote(t *testing.T) {
	pool := covAPool(t)
	srv := mcp.NewServer(zap.NewNop())
	registerEngagementTools(srv, nil, pool, nil, nil, nil, false, false, execgate.OperatorApproval{}, nil, zap.NewNop())
	ctx := context.Background()
	// Without a bus the posture still changes; a missing id never reaches the store.
	started := covAOK(t, srv, ctx, mcp.ToolStartEngagement, map[string]any{"name": "quiet", "target": "quiet.example.com"})
	id := started["id"]
	text, isErr := covACall(t, srv, ctx, mcp.ToolSetEngagementOpsec, map[string]any{"engagement_id": id, "posture": "normal"})
	if isErr || !strings.Contains(text, "unset → normal") {
		t.Errorf("first posture = %v %q", isErr, text)
	}
	t.Setenv("HARNESS_OPSEC", "paranoid")
	text, isErr = covACall(t, srv, ctx, mcp.ToolSetEngagementOpsec, map[string]any{"engagement_id": id, "posture": "stealth"})
	if isErr || !strings.Contains(text, "HARNESS_OPSEC") {
		t.Errorf("global override note = %v %q", isErr, text)
	}
}

func TestSameTargetWithoutStore(t *testing.T) {
	t.Parallel()
	if sameTarget(context.Background(), nil, "app.example.com", "pin") {
		t.Error("without a targets store a target never matches the pin")
	}
	pool := covAPool(t)
	if sameTarget(context.Background(), pgdb.NewTargets(pool), "unknown.example.com", "pin") {
		t.Error("an unknown target is a different target")
	}
}
