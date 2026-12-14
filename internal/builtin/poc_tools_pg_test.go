package builtin

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/attest"
	"tester-harness/internal/config"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/events"
	"tester-harness/internal/evidence"
	"tester-harness/internal/execgate"
	"tester-harness/internal/mcp"
	"tester-harness/internal/redact"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
	"tester-harness/internal/toolapi"
)

// pocExec stands in for the sandbox "exec" tool run_exploit drives for a PoC:
// it records the command the PoC body would be written and run through.
type pocExec struct {
	mu    sync.Mutex
	calls []string
	text  string
}

func (e *pocExec) handle(_ context.Context, args map[string]any) (*toolapi.ToolResult, error) {
	e.mu.Lock()
	e.calls = append(e.calls, stringArg(args["command"]))
	e.mu.Unlock()
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: e.text}}}, nil
}

func (e *pocExec) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.calls)
}

func (e *pocExec) first() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.calls) == 0 {
		return ""
	}
	return e.calls[0]
}

type pocExploitFixture struct {
	ctx   context.Context
	d     exploitDeps
	exec  *pocExec
	bus   *captureBus
	engs  *pgdb.Engagements
	pocs  *pgdb.PoCArtifacts
	engID int64
	pool  *pgdb.Pool
}

func newPoCExploitFixture(t *testing.T) pocExploitFixture {
	t.Helper()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	scope := []byte(`{"hostnames":["app.example.com"]}`)
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "poc-exploit", Target: "app.example.com", Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	authz := pgdb.NewAuthorizations(pool)
	a, _, err := authz.Create(ctx, pgdb.CreateAuthorizationInput{
		Title: "letter", ClientName: "Example Corp", Document: []byte("poc letter"), AttestedBy: "operator",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := engs.SetAuthorization(ctx, eng.ID, a.ID, nil); err != nil {
		t.Fatal(err)
	}
	store, err := evidence.New(t.TempDir(), 0, redact.New(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	approvals := pgdb.NewApprovals(pool)
	srv := mcp.NewServer(zap.NewNop())
	exec := &pocExec{text: "pwned"}
	srv.RegisterTool(toolapi.Tool{Name: "exec", InputSchema: map[string]any{"type": "object"}}, exec.handle)
	bus := &captureBus{}
	d := exploitDeps{
		server: srv, engagements: engs, attempts: pgdb.NewExploitAttempts(pool),
		cat: pgdb.NewExploitCatalogue(pool), pocs: pgdb.NewPoCArtifacts(pool), signoffs: pgdb.NewSignoffs(pool), authz: authz,
		approvals: approvals, evidence: store, redactor: redact.New(nil), bus: bus, logger: zap.NewNop(),
		saltPrefix: "poc-",
		sandboxes: map[string]sandbox.Config{
			"win-box": {OS: "windows", Zone: "dmz", ContainerName: "win-1"},
		},
	}
	bound, err := sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, scope, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	return pocExploitFixture{ctx: bound, d: d, exec: exec, bus: bus, engs: engs, pocs: pgdb.NewPoCArtifacts(pool), engID: eng.ID, pool: pool}
}

// otherEngagement starts a second engagement and binds a context to it.
func (f pocExploitFixture) otherEngagement(t *testing.T) context.Context {
	t.Helper()
	scope := []byte(`{"hostnames":["other.example.com"]}`)
	eng, err := f.engs.Start(context.Background(), pgdb.Engagement{Name: "poc-other", Target: "other.example.com", Scope: scope})
	if err != nil {
		t.Fatal(err)
	}
	bound, err := sandbox.BindEngagement(context.Background(), eng.ID, eng.TargetIDString(), eng.Target, scope, sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	return bound
}

// enrolSigner creates operator "alice" with one enrolled key and seals the
// audit chain, returning the key id and private key to sign a statement.
func enrolSigner(t *testing.T, pool *pgdb.Pool) (string, ed25519.PrivateKey) {
	t.Helper()
	ctx := context.Background()
	ops := pgdb.NewOperators(pool)
	op, err := ops.Create(ctx, "alice", "")
	if err != nil {
		t.Fatal(err)
	}
	priv, keyID := pocSignerKey()
	if _, err := ops.EnrolKey(ctx, op.ID, "ed25519", priv.Public().(ed25519.PublicKey), keyID, "", nil); err != nil {
		t.Fatal(err)
	}
	acts := pgdb.NewActivityEvents(pool)
	if err := acts.Insert(ctx, pgdb.ActivityEventInsert{EventType: "note", Source: "operator", Title: "history"}); err != nil {
		t.Fatal(err)
	}
	if _, err := acts.SealChain(ctx, 0); err != nil {
		t.Fatal(err)
	}
	return keyID, priv
}

func pocSignerKey() (ed25519.PrivateKey, string) {
	priv := ed25519.NewKeyFromSeed([]byte(strings.Repeat("p", ed25519.SeedSize)))
	return priv, attest.KeyID(priv.Public().(ed25519.PublicKey))
}

// approvedPoC drafts, submits and approves a PoC with an enrolled operator key.
func (f pocExploitFixture) approvedPoC(t *testing.T) int64 {
	t.Helper()
	keyID, priv := enrolSigner(t, f.pool)
	return f.approvedPoCWith(t, keyID, priv, "print('pwned')")
}

// approvedPoCWith drafts, submits and approves a PoC body under an already
// enrolled operator key, so several artifacts can share one signer.
func (f pocExploitFixture) approvedPoCWith(t *testing.T, keyID string, priv ed25519.PrivateKey, body string) int64 {
	t.Helper()
	rec, err := f.pocs.Draft(f.ctx, pgdb.DraftPoCInput{
		EngagementID: f.engID, Language: pgdb.PoCLanguagePython, Body: body,
		PredicateKind: "output_contains", PredicateMark: "pwned", DraftedBy: "agent:conn-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pocs.Submit(f.ctx, rec.ID, f.engID); err != nil {
		t.Fatal(err)
	}
	prep, err := f.pocs.PrepareApprove(f.ctx, pgdb.PrepareApproveInput{PoCID: rec.ID, Operator: "alice", KeyID: keyID})
	if err != nil {
		t.Fatal(err)
	}
	env, err := attest.Sign(priv, prep.Statement)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.pocs.ApproveSigned(f.ctx, pgdb.ApproveSignedInput{PoCID: rec.ID, Envelope: env, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	return rec.ID
}

func (f pocExploitFixture) draftedPoC(t *testing.T, status string) int64 {
	t.Helper()
	rec, err := f.pocs.Draft(f.ctx, pgdb.DraftPoCInput{
		EngagementID: f.engID, Language: pgdb.PoCLanguagePython, Body: "print('x')", DraftedBy: "agent:conn-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	if status == pgdb.PoCStatusSubmitted {
		if _, err := f.pocs.Submit(f.ctx, rec.ID, f.engID); err != nil {
			t.Fatal(err)
		}
	}
	return rec.ID
}

func (f pocExploitFixture) run(t *testing.T, ctx context.Context, args map[string]any) (string, bool) {
	t.Helper()
	res, err := runExploit(ctx, f.d, args)
	if err != nil {
		t.Fatal(err)
	}
	return res.Content[0].Text, res.IsError
}

func TestRunExploitRefusesUnapprovedPoC(t *testing.T) {
	t.Parallel()
	f := newPoCExploitFixture(t)
	for _, status := range []string{pgdb.PoCStatusDraft, pgdb.PoCStatusSubmitted} {
		id := f.draftedPoC(t, status)
		msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "app.example.com"})
		if !isErr || !strings.Contains(msg, "does not resolve to an approved") {
			t.Errorf("%s PoC: (%v) %q", status, isErr, msg)
		}
	}
	msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:999999", "target": "app.example.com"})
	if !isErr || !strings.Contains(msg, "does not resolve") {
		t.Errorf("absent PoC: (%v) %q", isErr, msg)
	}
	if f.exec.count() != 0 {
		t.Errorf("exec dispatched %d times for unrunnable PoCs", f.exec.count())
	}
}

func TestRunExploitDispatchesApprovedPoC(t *testing.T) {
	t.Parallel()
	f := newPoCExploitFixture(t)
	id := f.approvedPoC(t)
	msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "app.example.com"})
	if isErr {
		t.Fatalf("approved PoC refused: %q", msg)
	}
	if !strings.Contains(msg, "PROVEN") {
		t.Errorf("result = %q, want a proven attempt (predicate held)", msg)
	}
	if f.exec.count() != 1 {
		t.Fatalf("exec calls = %d, want 1", f.exec.count())
	}
	cmd := f.exec.first()
	if !strings.Contains(cmd, "python3") || !strings.Contains(cmd, "base64 -d") {
		t.Errorf("PoC command does not write+run the body in the sandbox: %q", cmd)
	}
	atts, err := pgdb.NewExploitAttempts(f.pool).ListForEngagement(f.ctx, f.engID, 10)
	if err != nil || len(atts) == 0 {
		t.Fatalf("attempts = %v, %v", atts, err)
	}
	if atts[0].Catalogue != "poc" || atts[0].Technique != "poc:"+strconv.FormatInt(id, 10) || atts[0].Outcome != pgdb.OutcomeSucceeded {
		t.Errorf("recorded attempt = %+v", atts[0])
	}
}

func TestRunExploitReVerifiesPoCSignoff(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	t.Run("a consistently re-hashed body edit is refused and recorded", func(t *testing.T) {
		f := newPoCExploitFixture(t)
		id := f.approvedPoC(t)
		edited := "print('tampered')"
		// Edit the body and its digest together so the row's own columns agree:
		// only re-verifying the operator's signature can refuse it.
		if _, err := f.pool.Exec(ctx, `UPDATE harness.poc_artifacts SET body = $2, body_sha256 = $3 WHERE id = $1`,
			id, edited, pgdb.PoCBodyDigest(edited)); err != nil {
			t.Fatal(err)
		}
		msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "app.example.com"})
		if !isErr || !strings.Contains(msg, "does not cover this exact PoC body") || !strings.Contains(msg, "recorded") {
			t.Errorf("edited PoC: (%v) %q, want a recorded sign-off refusal", isErr, msg)
		}
		if f.exec.count() != 0 {
			t.Errorf("exec dispatched %d times for a PoC the operator did not sign", f.exec.count())
		}
		atts, err := pgdb.NewExploitAttempts(f.pool).ListForEngagement(f.ctx, f.engID, 10)
		if err != nil || len(atts) == 0 || atts[0].Outcome != pgdb.OutcomeRefused {
			t.Errorf("attempts = %+v, %v; want a recorded refusal", atts, err)
		}
	})

	t.Run("a repointed signoff_id is refused", func(t *testing.T) {
		f := newPoCExploitFixture(t)
		keyID, priv := enrolSigner(t, f.pool)
		a := f.approvedPoCWith(t, keyID, priv, "print('a')")
		b := f.approvedPoCWith(t, keyID, priv, "print('b')")
		bRow, err := f.pocs.Get(ctx, b)
		if err != nil || bRow.SignoffID == nil {
			t.Fatalf("second approved PoC = %+v, %v", bRow, err)
		}
		// signoff_id is UNIQUE: free it from b (superseding b) before pointing a
		// at it, which is the row state a tampered database would present.
		if _, err := f.pool.Exec(ctx, `UPDATE harness.poc_artifacts SET status = $2, signoff_id = NULL WHERE id = $1`, b, pgdb.PoCStatusSuperseded); err != nil {
			t.Fatal(err)
		}
		if _, err := f.pool.Exec(ctx, `UPDATE harness.poc_artifacts SET signoff_id = $2 WHERE id = $1`, a, *bRow.SignoffID); err != nil {
			t.Fatal(err)
		}
		msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(a, 10), "target": "app.example.com"})
		if !isErr || !strings.Contains(msg, "does not cover this exact PoC body") {
			t.Errorf("repointed PoC: (%v) %q, want a sign-off refusal", isErr, msg)
		}
		if f.exec.count() != 0 {
			t.Errorf("exec dispatched %d times for a repointed sign-off", f.exec.count())
		}
	})
}

func TestRunExploitRefusesOutOfScopePoC(t *testing.T) {
	t.Parallel()
	f := newPoCExploitFixture(t)
	id := f.approvedPoC(t)
	msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "other.example.com"})
	if !isErr || !strings.Contains(msg, "outside the engagement's rules of engagement") {
		t.Errorf("out-of-scope PoC: (%v) %q", isErr, msg)
	}
	if f.exec.count() != 0 {
		t.Errorf("out-of-scope PoC dispatched exec %d times", f.exec.count())
	}
}

func TestPoCToolsHandlers(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "poc-tools", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	srv := mcp.NewServer(zap.NewNop())
	bus := &captureBus{}
	registerPoCTools(pocDeps{server: srv, pocs: pgdb.NewPoCArtifacts(pool), bus: bus, logger: zap.NewNop()})
	bound, err := sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, []byte(`{}`), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}

	draft, _, err := srv.CallTool(bound, toolDraftPoC, map[string]any{
		"language": "python", "body": "print('poc')", "cve_id": "CVE-2021-44228",
	})
	if err != nil || draft.IsError {
		t.Fatalf("draft_poc: %+v, %v", draft, err)
	}
	if !strings.Contains(draft.Content[0].Text, "inert") {
		t.Errorf("draft result = %q", draft.Content[0].Text)
	}
	list, _, err := srv.CallTool(bound, toolListPoCs, map[string]any{})
	if err != nil || list.IsError {
		t.Fatalf("list_pocs: %+v, %v", list, err)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(list.Content[0].Text), &rows); err != nil || len(rows) != 1 || rows[0]["status"] != "draft" {
		t.Errorf("list_pocs = %s, %v", list.Content[0].Text, err)
	}
	sub, _, err := srv.CallTool(bound, toolSubmitPoC, map[string]any{"poc_id": rows[0]["id"]})
	if err != nil || sub.IsError {
		t.Fatalf("submit_poc: %+v, %v", sub, err)
	}

	// There is no approve tool on the agent surface.
	for _, def := range srv.GetAllTools() {
		if def.Name == "approve_poc" || def.Name == "review_poc" {
			t.Errorf("an agent-facing approve tool %q is registered", def.Name)
		}
	}

	var drafted, submitted int
	for _, ev := range bus.events {
		if ev.Type == events.TypePoCDrafted {
			drafted++
		}
		if ev.Type == events.TypePoCSubmitted {
			submitted++
		}
	}
	if drafted != 1 || submitted != 1 {
		t.Errorf("events: drafted=%d submitted=%d", drafted, submitted)
	}
}

func TestPoCToolsRefuseWithoutEngagement(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	srv := mcp.NewServer(zap.NewNop())
	registerPoCTools(pocDeps{server: srv, pocs: pgdb.NewPoCArtifacts(pool), logger: zap.NewNop()})

	// A store but no bound engagement: refused and reported.
	if res, _, err := srv.CallTool(ctx, toolDraftPoC, map[string]any{"language": "python", "body": "x"}); err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "No active engagement") {
		t.Errorf("draft without engagement = %+v, %v", res, err)
	}
	if res, _, err := srv.CallTool(ctx, toolSubmitPoC, map[string]any{"poc_id": 1}); err != nil || !res.IsError {
		t.Errorf("submit without engagement = %+v, %v", res, err)
	}
	if res, _, err := srv.CallTool(ctx, toolListPoCs, map[string]any{}); err != nil || !res.IsError {
		t.Errorf("list without engagement = %+v, %v", res, err)
	}
}

func TestPoCToolsSubmitAndListFilters(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "poc-filters", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	srv := mcp.NewServer(zap.NewNop())
	bus := &captureBus{}
	registerPoCTools(pocDeps{server: srv, pocs: pgdb.NewPoCArtifacts(pool), bus: bus, logger: zap.NewNop()})
	bound, err := sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, []byte(`{}`), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}

	// source_refs travels as provenance; status filter and limit are honoured.
	if _, _, err := srv.CallTool(bound, toolDraftPoC, map[string]any{
		"language": "python", "body": "print(1)", "source_refs": []any{"https://example.com/1"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := srv.CallTool(bound, toolDraftPoC, map[string]any{"language": "sh", "body": "echo 2"}); err != nil {
		t.Fatal(err)
	}
	all, _, err := srv.CallTool(bound, toolListPoCs, map[string]any{"limit": 1})
	if err != nil || all.IsError {
		t.Fatalf("list with limit: %+v, %v", all, err)
	}
	var rows []map[string]any
	if err := json.Unmarshal([]byte(all.Content[0].Text), &rows); err != nil || len(rows) != 1 {
		t.Errorf("list with limit = %s (%v)", all.Content[0].Text, err)
	}
	filtered, _, err := srv.CallTool(bound, toolListPoCs, map[string]any{"status": "approved"})
	if err != nil || filtered.IsError {
		t.Fatalf("list with status: %+v, %v", filtered, err)
	}
	if err := json.Unmarshal([]byte(filtered.Content[0].Text), &rows); err != nil || len(rows) != 0 {
		t.Errorf("list filtered to approved = %s (%v)", filtered.Content[0].Text, err)
	}

	// submit with no poc_id refuses.
	if res, _, err := srv.CallTool(bound, toolSubmitPoC, map[string]any{}); err != nil || !res.IsError {
		t.Errorf("submit without poc_id = %+v, %v", res, err)
	}
}

func TestRunExploitRefusesCrossEngagementPoC(t *testing.T) {
	t.Parallel()
	f := newPoCExploitFixture(t)
	id := f.approvedPoC(t)
	other := f.otherEngagement(t)
	msg, isErr := f.run(t, other, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "other.example.com"})
	if !isErr || !strings.Contains(msg, "does not resolve to an approved") {
		t.Errorf("cross-engagement PoC = (%v) %q", isErr, msg)
	}
	if f.exec.count() != 0 {
		t.Errorf("a foreign PoC dispatched exec %d times", f.exec.count())
	}
}

func TestRunExploitRefusesTamperedBody(t *testing.T) {
	t.Parallel()
	f := newPoCExploitFixture(t)
	id := f.approvedPoC(t)
	if _, err := f.pool.Exec(f.ctx, `UPDATE harness.poc_artifacts SET body = 'tampered' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "app.example.com"})
	if !isErr || !strings.Contains(msg, "no longer hashes to its recorded body_sha256") {
		t.Errorf("tampered-body PoC = (%v) %q", isErr, msg)
	}
	if f.exec.count() != 0 {
		t.Errorf("a tampered PoC dispatched exec %d times", f.exec.count())
	}
}

func TestRunExploitRefusesWindowsSandboxPoC(t *testing.T) {
	t.Parallel()
	f := newPoCExploitFixture(t)
	id := f.approvedPoC(t)
	msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "app.example.com", "sandbox": "win-box"})
	if !isErr || !strings.Contains(msg, "cannot run") {
		t.Errorf("windows-sandbox PoC = (%v) %q", isErr, msg)
	}
	if f.exec.count() != 0 {
		t.Errorf("a PoC on a Windows sandbox dispatched exec %d times", f.exec.count())
	}
}

func TestDraftPoCRejectsNonStringSourceRefs(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	pool, err := pgdb.New(ctx, pgtest.Acquire(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "poc-refs", Target: "app.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	srv := mcp.NewServer(zap.NewNop())
	registerPoCTools(pocDeps{server: srv, pocs: pgdb.NewPoCArtifacts(pool), logger: zap.NewNop()})
	bound, err := sandbox.BindEngagement(ctx, eng.ID, eng.TargetIDString(), eng.Target, []byte(`{}`), sandbox.EngagementState{})
	if err != nil {
		t.Fatal(err)
	}
	res, _, err := srv.CallTool(bound, toolDraftPoC, map[string]any{
		"language": "python", "body": "print(1)", "source_refs": []any{42},
	})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].Text, "source_refs must be a list of non-empty strings") {
		t.Errorf("non-string source_refs = %+v, %v", res, err)
	}
}

// denyGate is a real ApprovalGate backed by the Postgres approvals store that
// denies every held action, so the PoC path's runtime approval gate is
// exercised end to end and the denial is visible to run_exploit's own checks.
type denyGate struct{ store *pgdb.Approvals }

func (g denyGate) Create(ctx context.Context, in pgdb.CreateApprovalInput) (pgdb.ApprovalRequest, error) {
	req, err := g.store.Create(ctx, in)
	if err != nil {
		return req, err
	}
	denied, err := g.store.Decide(ctx, req.ID, false, "operator", "denied by the test gate")
	if err != nil {
		return req, err
	}
	return denied, nil
}
func (g denyGate) AwaitDecision(ctx context.Context, id int64, poll time.Duration) (pgdb.ApprovalRequest, error) {
	return g.store.AwaitDecision(ctx, id, poll)
}

func TestRunExploitPoCRequiresRuntimeApproval(t *testing.T) {
	t.Parallel()
	f := newPoCExploitFixture(t)
	id := f.approvedPoC(t)

	// Replace the stubbed exec with a real execgate.Executor whose approval
	// gate denies, so the nested exec gating is exercised end to end.
	ex := execgate.NewExecutor(&config.SecurityConfig{}, sandbox.Config{}, f.d.server, zap.NewNop())
	ex.SetApprovals(execgate.OperatorApproval{Gate: denyGate{store: f.d.approvals}, Poll: time.Millisecond})
	f.d.server.RegisterTool(toolapi.Tool{Name: "exec", InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, args map[string]any) (*toolapi.ToolResult, error) {
			return ex.ExecuteTool(ctx, "exec", args)
		})

	msg, isErr := f.run(t, f.ctx, map[string]any{"technique": "poc:" + strconv.FormatInt(id, 10), "target": "app.example.com"})
	if !isErr || !strings.Contains(msg, "DENIED") {
		t.Errorf("PoC under a denied runtime approval = (%v) %q", isErr, msg)
	}
}
