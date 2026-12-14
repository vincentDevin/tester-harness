package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"tester-harness/internal/preflight"
)

// --- flag helpers ----------------------------------------------------------

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type kvList map[string]string

func (k *kvList) String() string {
	parts := make([]string, 0, len(*k))
	for key, v := range *k {
		parts = append(parts, key+"="+v)
	}
	return strings.Join(parts, ",")
}

func (k *kvList) Set(v string) error {
	key, val, ok := strings.Cut(v, "=")
	if !ok || strings.TrimSpace(key) == "" {
		return fmt.Errorf("expected key=value, got %q", v)
	}
	if *k == nil {
		*k = map[string]string{}
	}
	(*k)[strings.TrimSpace(key)] = val
	return nil
}

// parseArgs accepts flags and positionals in any order.
func (a *app) parseArgs(fs *flag.FlagSet, args []string) ([]string, bool) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if err == flag.ErrHelp {
				return nil, false
			}
			a.ui.fail("%v", err)
			return nil, false
		}
		if a.tokenFlag != "" {
			a.token = a.tokenFlag
		}
		if a.clientFlag != "" {
			a.client = a.clientFlag
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, true
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func (a *app) parse(fs *flag.FlagSet, args []string) bool {
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return false
		}
		a.ui.fail("%v", err)
		return false
	}
	if a.tokenFlag != "" {
		a.token = a.tokenFlag
	}
	if a.clientFlag != "" {
		a.client = a.clientFlag
	}
	return true
}

func (a *app) needToken() bool {
	if a.token == "" {
		a.ui.fail("no admin token: set HARNESS_HTTP_TOKEN, add it to .env, or pass --token")
		return false
	}
	return true
}

// --- doctor / stack --------------------------------------------------------

func (a *app) cmdDoctor(rest []string) int {
	fs := a.flags("doctor")
	cfg := fs.String("config", "config.yaml", "path to config.yaml")
	local := fs.Bool("local", false, "run the preflight on this host instead of inside the container")
	if !a.parse(fs, rest) {
		return 2
	}
	ctx, cancel := a.timeout()
	defer cancel()
	if *local {
		a.localDoctor = true
	}
	if a.runDoctor(ctx, *cfg) {
		return 0
	}
	return 1
}

func (a *app) runDoctor(ctx context.Context, cfg string) bool {
	if !a.localDoctor && a.composeHarnessRunning(ctx) {
		cmd := exec.CommandContext(ctx, "docker", "compose", "exec", "-T", "harness", "harness", "--doctor")
		cmd.Dir = a.root
		out, err := cmd.CombinedOutput()
		fmt.Fprint(a.ui.out, string(out))
		if err != nil {
			a.ui.fail("preflight found problems; fix them above and retry")
			return false
		}
		a.ui.ok("environment is ready (checked inside the running container)")
		return true
	}
	report := preflight.Run(ctx, cfg)
	fmt.Fprint(a.ui.out, report.String())
	if !report.OK() {
		a.ui.fail("preflight found problems; fix them above and retry")
		return false
	}
	a.ui.ok("environment is ready")
	return true
}

func (a *app) composeHarnessRunning(ctx context.Context) bool {
	cmd := exec.CommandContext(ctx, "docker", "compose", "ps", "-q", "harness")
	cmd.Dir = a.root
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) != ""
}

func (a *app) cmdUp(rest []string) int {
	fs := a.flags("up")
	build := fs.Bool("build", true, "build images before starting")
	if !a.parse(fs, rest) {
		return 2
	}
	ctx, cancel := a.timeout()
	defer cancel()
	args := []string{"up", "-d"}
	if *build {
		args = append(args, "--build")
	}
	return a.runCompose(ctx, args...)
}

func (a *app) cmdDown(rest []string) int {
	fs := a.flags("down")
	volumes := fs.Bool("volumes", false, "also delete the Postgres and evidence volumes")
	if !a.parse(fs, rest) {
		return 2
	}
	if *volumes && !a.yes && !a.ui.askYes("this deletes the database and audit history — continue?", false) {
		a.ui.note("cancelled")
		return 0
	}
	ctx, cancel := a.timeout()
	defer cancel()
	args := []string{"down"}
	if *volumes {
		args = append(args, "-v")
	}
	return a.runCompose(ctx, args...)
}

func (a *app) cmdLogs(rest []string) int {
	fs := a.flags("logs")
	if !a.parse(fs, rest) {
		return 2
	}
	ctx, cancel := a.timeout()
	defer cancel()
	return a.runCompose(ctx, "logs", "-f", "harness")
}

func (a *app) runCompose(ctx context.Context, args ...string) int {
	cmd := exec.CommandContext(ctx, "docker", append([]string{"compose"}, args...)...) //nolint:gosec // G204: docker compose is the operator's stack tool
	cmd.Dir = a.root
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		a.ui.fail("docker compose %s: %v", strings.Join(args, " "), err)
		return 1
	}
	a.ui.ok("docker compose %s", strings.Join(args, " "))
	return 0
}

// --- status ----------------------------------------------------------------

func (a *app) cmdStatus(rest []string) int {
	fs := a.flags("status")
	if !a.parse(fs, rest) {
		return 2
	}
	ctx, cancel := a.timeout()
	defer cancel()
	a.printStatus(ctx)
	return 0
}

func (a *app) printStatus(ctx context.Context) {
	a.ui.printf("%s %s\n", a.ui.bold("server"), a.baseURL)
	var health map[string]any
	if err := a.getJSON(ctx, "/api/health", &health); err != nil {
		a.ui.fail("health: %v", err)
	} else {
		a.ui.ok("health: %v", health["status"])
	}
	var engs struct {
		Items []engagementRow `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/engagements", &engs); err == nil {
		active := 0
		for _, e := range engs.Items {
			if e.Status == "in_progress" || e.Status == "planned" {
				active++
			}
		}
		a.ui.ok("engagements: %d total, %d active", len(engs.Items), active)
	}
	if a.token != "" {
		if items := a.pendingApprovals(ctx, 0); len(items) > 0 {
			a.ui.warn("approvals waiting: %d (run: harness-cli approvals list)", len(items))
		}
	}
}

// --- engagements -----------------------------------------------------------

type engagementRow struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Target    string `json:"target"`
	Status    string `json:"status"`
	StartedAt string `json:"started_at"`
}

func (a *app) cmdEngage(rest []string) int {
	if len(rest) == 0 {
		a.menuEngage()
		return 0
	}
	sub, args := rest[0], rest[1:]
	switch sub {
	case "start":
		fs := a.flags("engage start")
		name := fs.String("name", "", "engagement label")
		target := fs.String("target", "", "canonical target (hostname, URL or CIDR)")
		var cidrs, hosts, globs stringList
		fs.Var(&cidrs, "cidr", "in-scope CIDR (repeatable)")
		fs.Var(&hosts, "host", "in-scope hostname/suffix (repeatable)")
		fs.Var(&globs, "url-glob", "in-scope URL glob (repeatable)")
		auth := fs.Int64("authorization", 0, "authorization id to cite")
		role := fs.String("role", "", "role that drives the engagement")
		notes := fs.String("notes", "", "free-form notes")
		if !a.parse(fs, args) {
			return 2
		}
		ctx, cancel := a.timeout()
		defer cancel()
		id, status, err := a.startEngagement(ctx, *name, *target, []string(cidrs), []string(hosts), []string(globs), *auth, *role, *notes)
		if err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		a.ui.ok("engagement %d started (%s)", id, status)
		if status == "planned" {
			a.ui.note("planned: draft and sign the RoE first — harness-cli signoff roe %d --draft --cidr <scope>", id)
		}
		return 0
	case "list":
		ctx, cancel := a.timeout()
		defer cancel()
		a.listEngagements(ctx)
		return 0
	case "finish":
		fs := a.flags("engage finish")
		id := fs.Int64("id", 0, "engagement id")
		status := fs.String("status", "complete", "complete|aborted")
		notes := fs.String("notes", "", "closing notes")
		if !a.parse(fs, args) || *id == 0 {
			return 2
		}
		ctx, cancel := a.timeout()
		defer cancel()
		if err := a.finishEngagement(ctx, *id, *status, *notes); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	default:
		a.ui.fail("unknown engage subcommand %q (start|list|finish)", sub)
		return 2
	}
}

func (a *app) startEngagement(ctx context.Context, name, target string, cidrs, hosts, globs []string, auth int64, role, notes string) (int64, string, error) {
	if name == "" {
		name = fmt.Sprintf("engagement-%s", time.Now().Format("20060102-150405"))
	}
	scope := map[string]any{}
	if len(cidrs) > 0 {
		scope["cidrs"] = cidrs
	}
	if len(hosts) > 0 {
		scope["hostnames"] = hosts
	}
	if len(globs) > 0 {
		scope["url_globs"] = globs
	}
	args := map[string]any{"name": name, "target": target, "scope": scope}
	if auth > 0 {
		args["authorization_id"] = auth
	}
	if role != "" {
		args["role_id"] = role
	}
	if notes != "" {
		args["notes"] = notes
	}
	res, err := a.callToolJSON(ctx, "start_engagement", args, 0)
	if err != nil {
		return 0, "", err
	}
	id := int64(num(res["id"]))
	a.currentEngagement = id
	return id, str(res["status"]), nil
}

func (a *app) listEngagements(ctx context.Context) {
	var body struct {
		Items []engagementRow `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/engagements", &body); err != nil {
		a.ui.fail("%v", err)
		return
	}
	rows := make([][]string, 0, len(body.Items))
	for _, e := range body.Items {
		rows = append(rows, []string{fmt.Sprint(e.ID), e.Name, e.Target, e.Status, e.StartedAt})
	}
	a.ui.table([]string{"id", "name", "target", "status", "started"}, rows)
}

func (a *app) finishEngagement(ctx context.Context, id int64, status, notes string) error {
	if status == "" {
		status = "complete"
	}
	args := map[string]any{"id": id, "status": status}
	if notes != "" {
		args["notes"] = notes
	}
	if _, err := a.callToolJSON(ctx, "finish_engagement", args, id); err != nil {
		return err
	}
	a.ui.ok("engagement %d %s", id, status)
	return nil
}

// --- tools -----------------------------------------------------------------

func (a *app) cmdTools(rest []string) int {
	fs := a.flags("tools")
	if !a.parse(fs, rest) {
		return 2
	}
	ctx, cancel := a.timeout()
	defer cancel()
	tools, err := a.listTools(ctx)
	if err != nil {
		a.ui.fail("%v", err)
		return 1
	}
	names := make([]string, 0, len(tools))
	for _, t := range tools {
		names = append(names, t.Name)
	}
	if a.jsonOut {
		_ = json.NewEncoder(a.ui.out).Encode(names)
		return 0
	}
	rows := make([][]string, 0, len(tools))
	for _, t := range tools {
		rows = append(rows, []string{t.Name, truncate(t.Description, 70)})
	}
	a.ui.table([]string{"tool", "description"}, rows)
	return 0
}

func (a *app) listTools(ctx context.Context) ([]*mcpTool, error) {
	sess, err := a.session(ctx)
	if err != nil {
		return nil, err
	}
	res, err := sess.ListTools(ctx, nil)
	if err != nil {
		return nil, err
	}
	out := make([]*mcpTool, 0, len(res.Tools))
	for _, t := range res.Tools {
		out = append(out, &mcpTool{Name: t.Name, Description: t.Description, Schema: t.InputSchema})
	}
	return out, nil
}

func (a *app) cmdRun(rest []string) int {
	fs := a.flags("run")
	var kv kvList
	fs.Var(&kv, "arg", "tool argument key=value (repeatable)")
	engagement := fs.Int64("engagement", 0, "engagement id to bind (default: the one started this session)")
	pos, ok := a.parseArgs(fs, rest)
	if !ok {
		return 2
	}
	if len(pos) == 0 {
		ctx, cancel := a.timeout()
		defer cancel()
		a.runToolInteractive(ctx)
		return 0
	}
	ctx, cancel := a.timeout()
	defer cancel()
	eng := *engagement
	if eng == 0 {
		eng = a.currentEngagement
	}
	args := map[string]any{}
	for k, v := range kv {
		args[k] = argValue(v)
	}
	if err := a.runTool(ctx, pos[0], args, eng); err != nil {
		return 1
	}
	return 0
}

// argValue passes JSON booleans/arrays/objects through as typed values while
// leaving ordinary strings untouched.
func argValue(v string) any {
	switch v {
	case "true":
		return true
	case "false":
		return false
	case "null":
		return nil
	}
	if len(v) > 0 && (v[0] == '{' || v[0] == '[') {
		var out any
		if json.Unmarshal([]byte(v), &out) == nil {
			return out
		}
	}
	return v
}

func (a *app) runTool(ctx context.Context, name string, args map[string]any, engagement int64) error {
	a.ui.note("calling %s …", name)
	text, isErr, err := a.callToolREST(ctx, name, args, engagement)
	if err != nil {
		a.ui.fail("%v", err)
		return err
	}
	if isErr {
		a.ui.fail("%s", truncate(text, 600))
		return fmt.Errorf("%s failed", name)
	}
	a.ui.line(text)
	return nil
}

func (a *app) runToolInteractive(ctx context.Context) {
	tools, err := a.listTools(ctx)
	if err != nil {
		a.ui.fail("%v", err)
		return
	}
	filter := strings.ToLower(a.ui.ask("filter tools (blank for all)", ""))
	var shown []*mcpTool
	for _, t := range tools {
		if filter == "" || strings.Contains(strings.ToLower(t.Name), filter) {
			shown = append(shown, t)
		}
	}
	if len(shown) == 0 {
		a.ui.warn("no tools match %q", filter)
		return
	}
	if len(shown) > 40 {
		shown = shown[:40]
		a.ui.note("showing the first 40 matches")
	}
	labels := make([]string, len(shown))
	for i, t := range shown {
		labels[i] = fmt.Sprintf("%-28s %s", t.Name, truncate(t.Description, 50))
	}
	choice := a.ui.pick("Tools", labels)
	if choice < 0 {
		return
	}
	t := shown[choice]
	args := map[string]any{}
	for _, req := range requiredFields(t.Schema) {
		desc := fieldDescription(t.Schema, req)
		args[req] = a.ui.ask("  "+req+desc, "")
	}
	if err := a.runTool(ctx, t.Name, args, a.currentEngagement); err != nil {
		return
	}
}

type mcpTool struct {
	Name        string
	Description string
	Schema      any
}

func schemaObject(schema any) map[string]any {
	m, _ := schema.(map[string]any)
	return m
}

func requiredFields(schema any) []string {
	m := schemaObject(schema)
	raw, _ := m["required"].([]any)
	out := make([]string, 0, len(raw))
	for _, r := range raw {
		if s, ok := r.(string); ok {
			out = append(out, s)
		}
	}
	if out == nil {
		if raw, ok := m["required"].([]string); ok {
			return raw
		}
	}
	return out
}

func fieldDescription(schema any, field string) string {
	m := schemaObject(schema)
	props, _ := m["properties"].(map[string]any)
	p, _ := props[field].(map[string]any)
	d, _ := p["description"].(string)
	if d == "" {
		return ""
	}
	return " — " + truncate(d, 70)
}

// --- approvals -------------------------------------------------------------

func (a *app) cmdApprovals(rest []string) int {
	if len(rest) == 0 {
		a.menuApprovals()
		return 0
	}
	sub, args := rest[0], rest[1:]
	ctx, cancel := a.timeout()
	defer cancel()
	switch sub {
	case "list":
		items := a.pendingApprovals(ctx, 0)
		if len(items) == 0 {
			a.ui.note("nothing is waiting for approval")
			return 0
		}
		rows := make([][]string, 0, len(items))
		for _, it := range items {
			rows = append(rows, []string{fmt.Sprint(it.ID), it.Tool, fmt.Sprint(it.EngagementID), truncate(it.Reason, 60)})
		}
		a.ui.table([]string{"id", "tool", "engagement", "reason"}, rows)
		return 0
	case "approve", "deny":
		fs := a.flags("approvals " + sub)
		key := fs.String("key", a.keyPath, "operator private key file for signing decisions")
		pos, ok := a.parseArgs(fs, args)
		if !ok || len(pos) == 0 {
			a.ui.fail("usage: approvals %s <id> [--key operator.key]", sub)
			return 2
		}
		id, _ := strconv.ParseInt(pos[0], 10, 64)
		approve := sub == "approve"
		if err := a.decideApproval(ctx, id, approve, "decided from harness-cli", *key); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		a.ui.ok("recorded %s for #%d", sub, id)
		return 0
	default:
		a.ui.fail("unknown approvals subcommand %q (list|approve|deny)", sub)
		return 2
	}
}

// --- authorizations & profile ---------------------------------------------

type authzRow struct {
	ID        int64          `json:"id"`
	Title     string         `json:"title"`
	Client    string         `json:"client_name"`
	InForce   bool           `json:"in_force"`
	Scope     map[string]any `json:"scope"`
	Summary   string         `json:"scope_summary"`
	ValidTill string         `json:"valid_until"`
}

func (a *app) cmdAuthz(rest []string) int {
	if len(rest) == 0 {
		a.menuAuthz()
		return 0
	}
	sub, args := rest[0], rest[1:]
	switch sub {
	case "list":
		ctx, cancel := a.timeout()
		defer cancel()
		a.listAuthz(ctx)
		return 0
	case "create":
		fs := a.flags("authz create")
		title := fs.String("title", "Local authorization", "authorization title")
		client := fs.String("client", "local-operator", "client name")
		key := fs.String("key", a.keyPath, "operator private key file for signing the authorization")
		var cidrs, hosts, globs stringList
		fs.Var(&cidrs, "cidr", "in-scope CIDR (repeatable)")
		fs.Var(&hosts, "host", "in-scope hostname (repeatable)")
		fs.Var(&globs, "url-glob", "in-scope URL glob (repeatable)")
		days := fs.Int("valid-days", 365, "validity in days")
		if !a.parse(fs, args) {
			return 2
		}
		ctx, cancel := a.timeout()
		defer cancel()
		id, err := a.createAuthz(ctx, *title, *client, []string(cidrs), []string(hosts), []string(globs), *days, *key)
		if err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		a.ui.ok("authorization %d recorded", id)
		return 0
	default:
		a.ui.fail("unknown authz subcommand %q (list|create)", sub)
		return 2
	}
}

func (a *app) listAuthz(ctx context.Context) {
	var body struct {
		Items []authzRow `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/authorizations", &body); err != nil {
		a.ui.fail("%v", err)
		return
	}
	rows := make([][]string, 0, len(body.Items))
	for _, it := range body.Items {
		scope := it.Summary
		if scope == "" && it.Scope != nil {
			raw, _ := json.Marshal(it.Scope)
			scope = string(raw)
		}
		rows = append(rows, []string{fmt.Sprint(it.ID), it.Title, it.Client, fmt.Sprint(it.InForce), truncate(scope, 50)})
	}
	a.ui.table([]string{"id", "title", "client", "in force", "scope"}, rows)
}

func (a *app) createAuthz(ctx context.Context, title, client string, cidrs, hosts, globs []string, days int, keyPath string) (int64, error) {
	scope := map[string]any{}
	if len(cidrs) > 0 {
		scope["cidrs"] = cidrs
	}
	if len(hosts) > 0 {
		scope["hostnames"] = hosts
	}
	if len(globs) > 0 {
		scope["url_globs"] = globs
	}
	scopeJSON, _ := json.Marshal(scope)
	now := time.Now().UTC()
	validFrom := now.Add(-5 * time.Minute).Format(time.RFC3339)
	validUntil := now.Add(time.Duration(days) * 24 * time.Hour).Format(time.RFC3339)
	document := fmt.Sprintf("Local authorization\nClient: %s\nScope: %s\nPurpose: recorded by harness-cli.\n", client, scopeJSON)
	sum := sha256.Sum256([]byte(document))
	env, err := a.signPreparedSignoff(ctx, "/api/authorizations/prepare", map[string]any{
		"attestation":     "recorded via harness-cli",
		"document_sha256": hex.EncodeToString(sum[:]),
		"client_name":     client,
		"valid_from":      validFrom,
		"valid_until":     validUntil,
		"scope":           json.RawMessage(scopeJSON),
	}, keyPath)
	if err != nil {
		return 0, err
	}
	envJSON, err := json.Marshal(env)
	if err != nil {
		return 0, err
	}
	status, raw, err := a.upload(ctx, "/api/authorizations", map[string]string{
		"title":         title,
		"client_name":   client,
		"scope_summary": fmt.Sprintf("%d cidrs, %d hosts, %d globs", len(cidrs), len(hosts), len(globs)),
		"envelope":      string(envJSON),
		"scope":         string(scopeJSON),
		"valid_from":    validFrom,
		"valid_until":   validUntil,
	}, "document", "authorization.txt", []byte(document))
	if err != nil {
		return 0, err
	}
	if status != 200 && status != 201 && status != 409 {
		return 0, apiError(status, raw)
	}
	var resp struct {
		ID            int64 `json:"id"`
		Authorization *struct {
			ID int64 `json:"id"`
		} `json:"authorization"`
	}
	_ = json.Unmarshal(raw, &resp)
	if resp.Authorization != nil && resp.Authorization.ID != 0 {
		return resp.Authorization.ID, nil
	}
	return resp.ID, nil
}

func (a *app) createAuthzInteractive() {
	title := a.ui.ask("title", "Local authorization")
	client := a.ui.ask("client name", "local-operator")
	cidr := a.ui.ask("in-scope CIDR", "192.0.2.0/24")
	host := a.ui.ask("in-scope hostname (blank for none)", "")
	days := a.ui.ask("valid days", "365")
	var hosts []string
	if host != "" {
		hosts = []string{host}
	}
	n, _ := strconv.Atoi(days)
	ctx, cancel := a.timeout()
	defer cancel()
	id, err := a.createAuthz(ctx, title, client, []string{cidr}, hosts, nil, n, a.keyPath)
	if err != nil {
		a.ui.fail("%v", err)
		return
	}
	a.ui.ok("authorization %d recorded", id)
}

const allowAllRule = "full-tilt allow all (below hard denies)"

func (a *app) cmdProfile(rest []string) int {
	if len(rest) == 0 {
		a.ui.fail("usage: profile fulltilt|inbox")
		return 2
	}
	sub, args := rest[0], rest[1:]
	ctx, cancel := a.timeout()
	defer cancel()
	switch sub {
	case "inbox":
		if err := a.setProfileInbox(ctx); err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		return 0
	case "fulltilt":
		fs := a.flags("profile fulltilt")
		var cidrs, hosts stringList
		fs.Var(&cidrs, "cidr", "authorized CIDR (repeatable)")
		fs.Var(&hosts, "host", "authorized hostname (repeatable)")
		days := fs.Int("valid-days", 365, "authorization validity in days")
		if !a.parse(fs, args) {
			return 2
		}
		if len(cidrs) == 0 && len(hosts) == 0 {
			a.ui.fail("pass at least one --cidr or --host: the profile is only as broad as the authorization you sign")
			return 2
		}
		if !a.needToken() {
			return 1
		}
		id, err := a.createAuthz(ctx, "Full-tilt authorization", "local-operator", []string(cidrs), []string(hosts), nil, *days, a.operator)
		if err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		rule, err := a.ensureAllowRule(ctx)
		if err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		a.ui.ok("full-tilt: authorization %d, allow rule %d", id, rule)
		a.ui.note("use: engage start --authorization %d --cidr … --target …", id)
		return 0
	default:
		a.ui.fail("unknown profile %q (fulltilt|inbox)", sub)
		return 2
	}
}

func (a *app) profileFulltiltInteractive() {
	cidr := a.ui.ask("authorized CIDR", "192.0.2.0/24")
	host := a.ui.ask("authorized hostname (blank for none)", "")
	var hosts []string
	if host != "" {
		hosts = []string{host}
	}
	ctx, cancel := a.timeout()
	defer cancel()
	if !a.needToken() {
		return
	}
	id, err := a.createAuthz(ctx, "Full-tilt authorization", "local-operator", []string{cidr}, hosts, nil, 365, a.operator)
	if err != nil {
		a.ui.fail("%v", err)
		return
	}
	rule, err := a.ensureAllowRule(ctx)
	if err != nil {
		a.ui.fail("%v", err)
		return
	}
	a.ui.ok("full-tilt: authorization %d, allow rule %d", id, rule)
}

func (a *app) ensureAllowRule(ctx context.Context) (int64, error) {
	var body struct {
		Items []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/intercept-rules", &body); err == nil {
		for _, r := range body.Items {
			if r.Name == allowAllRule {
				return r.ID, nil
			}
		}
	}
	var created struct {
		ID int64 `json:"id"`
	}
	err := a.postJSON(ctx, "/api/intercept-rules", map[string]any{
		"name": allowAllRule, "priority": 15, "match_type": "regex", "pattern": ".*",
		"action": "allow", "reason": "full-tilt profile: pre-approve commands below the hard denies",
	}, &created)
	return created.ID, err
}

func (a *app) setProfileInbox(ctx context.Context) error {
	var body struct {
		Items []struct {
			ID   int64  `json:"id"`
			Name string `json:"name"`
		} `json:"items"`
	}
	if err := a.getJSON(ctx, "/api/intercept-rules", &body); err != nil {
		return err
	}
	for _, r := range body.Items {
		if r.Name == allowAllRule {
			if err := a.delete(ctx, fmt.Sprintf("/api/intercept-rules/%d", r.ID)); err != nil {
				return err
			}
			a.ui.ok("inbox profile: high-risk actions will be held for approval (removed rule %d)", r.ID)
			return nil
		}
	}
	a.ui.note("inbox profile is already active")
	return nil
}

// --- dashboard / smoke -----------------------------------------------------

func (a *app) cmdDashboard(rest []string) int {
	fs := a.flags("dashboard")
	if !a.parse(fs, rest) {
		return 2
	}
	url := strings.TrimRight(a.baseURL, "/") + "/app/"
	opener := "xdg-open"
	if os.Getenv("OSTYPE") != "" && strings.Contains(os.Getenv("OSTYPE"), "darwin") {
		opener = "open"
	}
	if err := exec.Command(opener, url).Start(); err != nil { //nolint:gosec // G204: opener is a fixed binary name
		a.ui.note("open %s", url)
	}
	a.ui.ok("dashboard: %s", url)
	return 0
}

func (a *app) cmdSmoke(rest []string) int {
	fs := a.flags("smoke")
	auth := fs.Int64("authorization", 0, "authorization id for a live engagement test")
	target := fs.String("target", "", "target to scan (e.g. 192.0.2.10)")
	port := fs.String("port", "80", "port to check")
	cidr := fs.String("cidr", "", "in-scope CIDR (default: target/32)")
	if !a.parse(fs, rest) {
		return 2
	}
	ctx, cancel := a.timeout()
	defer cancel()
	if !a.runSmoke(ctx, *auth, *target, *port, *cidr) {
		return 1
	}
	return 0
}

func (a *app) runSmoke(ctx context.Context, auth int64, target, port, cidr string) bool {
	var health map[string]any
	if err := a.getJSON(ctx, "/api/health", &health); err != nil {
		a.ui.fail("health: %v", err)
		return false
	}
	a.ui.ok("health: %v", health["status"])

	tools, err := a.listTools(ctx)
	if err != nil {
		a.ui.fail("tools: %v", err)
		return false
	}
	a.ui.ok("tools: %d reachable", len(tools))

	if auth == 0 || target == "" {
		a.ui.note("pass --authorization and --target for the live engagement check")
		return true
	}
	if cidr == "" {
		cidr = target + "/32"
	}
	id, status, err := a.startEngagement(ctx, "smoke-"+time.Now().Format("150405"), target, []string{cidr}, nil, nil, auth, "", "smoke test")
	if err != nil {
		a.ui.fail("start_engagement: %v", err)
		return false
	}
	a.ui.ok("engagement %d %s", id, status)
	if err := a.runTool(ctx, "nmap", map[string]any{"target": target, "ports": port, "scan_type": "-sT -Pn"}, id); err != nil {
		_ = a.finishEngagement(ctx, id, "aborted", "smoke failed")
		return false
	}
	return a.finishEngagement(ctx, id, "complete", "smoke complete") == nil
}

// --- local binaries --------------------------------------------------------

// cmdBin runs one of the built cmd/ binaries with the checkout's .env loaded,
// which is what the server and helper CLIs expect.
func (a *app) cmdBin(rest []string) int {
	fs := a.flags("bin")
	if !a.parse(fs, rest) || fs.NArg() == 0 {
		a.ui.fail("usage: harness-cli bin <name> [args]")
		return 2
	}
	name := fs.Arg(0)
	binArgs := fs.Args()[1:]
	paths := []string{
		filepath.Join(a.root, "bin", name),
		filepath.Join(a.root, name),
	}
	var path string
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			path = p
			break
		}
	}
	if path == "" {
		a.ui.fail("no binary %q under bin/ or the repository root; run `make build`", name)
		return 1
	}
	cmd := exec.Command(path, binArgs...) //nolint:gosec // G204: the operator named the binary
	cmd.Dir = a.root
	cmd.Env = a.envWithDotEnv()
	cmd.Stdout, cmd.Stderr, cmd.Stdin = os.Stdout, os.Stderr, os.Stdin
	if err := cmd.Run(); err != nil {
		a.ui.fail("%s: %v", name, err)
		return 1
	}
	return 0
}

func (a *app) envWithDotEnv() []string {
	env := os.Environ()
	seen := map[string]bool{}
	for _, e := range env {
		if k, _, ok := strings.Cut(e, "="); ok {
			seen[k] = true
		}
	}
	raw, err := os.ReadFile(filepath.Join(a.root, ".env"))
	if err != nil {
		return env
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if seen[k] {
			continue
		}
		env = append(env, k+"="+v)
		seen[k] = true
	}
	return env
}

// --- small helpers ---------------------------------------------------------

func parseID(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, fmt.Errorf("an id is required")
	}
	return strconv.ParseInt(s, 10, 64)
}

func num(v any) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case int:
		return float64(n)
	case int64:
		return float64(n)
	}
	return 0
}

func str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// startEngagementInteractive is the menu-driven engagement form.
func (a *app) startEngagementInteractive() {
	name := a.ui.ask("name", "engagement-"+time.Now().Format("20060102-150405"))
	target := a.ui.ask("target (hostname, URL or CIDR)", "")
	cidr := a.ui.ask("in-scope CIDR (blank for none)", "")
	host := a.ui.ask("in-scope hostname (blank for none)", "")
	auth := a.ui.ask("authorization id (blank for none)", "")
	if target == "" {
		a.ui.warn("a target is required")
		return
	}
	var cidrs, hosts []string
	if cidr != "" {
		cidrs = []string{cidr}
	}
	if host != "" {
		hosts = []string{host}
	}
	var authID int64
	if auth != "" {
		id, err := parseID(auth)
		if err != nil {
			a.ui.fail("%v", err)
			return
		}
		authID = id
	}
	ctx, cancel := a.timeout()
	defer cancel()
	id, status, err := a.startEngagement(ctx, name, target, cidrs, hosts, nil, authID, "", "started from harness-cli")
	if err != nil {
		a.ui.fail("%v", err)
		return
	}
	a.ui.ok("engagement %d started (%s)", id, status)
}
