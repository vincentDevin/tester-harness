package builtin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"tester-harness/internal/beacontest"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/execgate"
	"tester-harness/internal/intercept"
	"tester-harness/internal/mcp"
	"tester-harness/internal/roe"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/toolapi"

	"go.uber.org/zap"
)

type beaconDeps struct {
	server      *mcp.Server
	engine      *beacontest.Engine
	engagements *pgdb.Engagements
	authz       *pgdb.Authorizations
	approvals   *pgdb.Approvals
	// rules are the engagement's allow/ask/deny rules; a signed RoE's allow
	// for a deploy stands in for the operator's approval. nil holds every one.
	rules     *pgdb.InterceptRules
	sandboxes map[string]sandbox.Config
	logger    *zap.Logger
}

// beaconListenerAllowlist is the operator-configured set of hostnames a beacon
// callback may target (HARNESS_BEACON_LISTENER_HOSTS, comma-separated). When
// empty, any validated http(s) listener is allowed; when set, the listener's
// host must be a member. It is an allow-list for the operator's own callback
// collectors (OAST), which are legitimately outside the engagement scope.
func beaconListenerAllowlist() map[string]bool {
	raw := strings.TrimSpace(os.Getenv("HARNESS_BEACON_LISTENER_HOSTS"))
	if raw == "" {
		return nil
	}
	out := map[string]bool{}
	for _, h := range strings.Split(raw, ",") {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			out[h] = true
		}
	}
	return out
}

// listenerPermitted checks a (already-validated) listener against the
// allow-list. A nil/empty allow-list permits anything that validated.
func listenerPermitted(allow map[string]bool, listener string) error {
	if len(allow) == 0 {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(listener))
	if err != nil {
		return fmt.Errorf("listener is not a valid URL")
	}
	if !allow[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("listener host %q is not in the operator's allow-list (HARNESS_BEACON_LISTENER_HOSTS)", u.Hostname())
	}
	return nil
}

// registerBeaconTools registers the self-cleaning persistence/beacon
// detection-validation tools. They require Postgres (the teardown ledger), so
// they are skipped when it is unavailable.
func registerBeaconTools(d beaconDeps) {
	if d.engine == nil {
		return
	}
	registerBeaconTechniques(d)
	registerBeaconDeploy(d)
	registerBeaconStatus(d)
	registerBeaconTeardown(d)
	d.logger.Info("Persistence/beacon test tools registered successfully")
}

func beaconErr(msg string) *toolapi.ToolResult {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: msg}}, IsError: true}
}

func beaconText(msg string) *toolapi.ToolResult {
	return &toolapi.ToolResult{Content: []toolapi.Content{{Type: "text", Text: msg}}}
}

// authorized returns "" if the engagement may run persistence tests, else a reason.
func (d beaconDeps) authorized(ctx context.Context, engID int64) string {
	if d.authz == nil || d.engagements == nil {
		return "Postgres is not configured; cannot verify authorization"
	}
	eng, err := d.engagements.Get(ctx, engID)
	if err != nil {
		return fmt.Sprintf("the engagement could not be loaded (%v)", err)
	}
	if eng.AuthorizationID == nil {
		return "this engagement cites no signed authorization; persistence tests require an authorized engagement"
	}
	auth, err := d.authz.Get(ctx, *eng.AuthorizationID)
	if err != nil {
		return fmt.Sprintf("authorization %d could not be loaded (%v)", *eng.AuthorizationID, err)
	}
	if ok, why := auth.CoversAt(time.Now()); !ok {
		return why
	}
	return ""
}

// roeDecision applies the engagement's rules to a deploy. A rule's deny
// refuses it. It is pre-allowed only when no rule asks or denies and an allow
// rule the signed Rules of Engagement in force installed matches it: the
// operator signed for exactly this. Rules that cannot be read, or an allow from
// anywhere else, leave the approval hold.
func (d beaconDeps) roeDecision(ctx context.Context, engID int64, box, technique string) (preAllowed bool, denied string) {
	roeID := sandbox.RoEFromContext(ctx).RoEID
	if d.rules == nil || roeID == 0 {
		return false, ""
	}
	rules, err := d.rules.Active(ctx, engID)
	if err != nil {
		d.logger.Warn("beacon deploy: intercept rules unavailable; holding for approval", zap.Int64("engagement_id", engID), zap.Error(err))
		return false, ""
	}
	call := intercept.Call{Tool: "beacon_test_deploy", Args: []string{box, technique}}
	opt := execgate.InterceptOptions(false)
	all, err := intercept.Evaluate(rules, call, opt)
	if err != nil {
		return false, ""
	}
	if all.Action == intercept.Deny {
		return false, all.Reason
	}
	signed := slices.DeleteFunc(slices.Clone(rules), func(r intercept.Rule) bool { return r.CreatedBy != roe.CreatedBy(roeID) })
	own, err := intercept.Evaluate(signed, call, opt)
	return err == nil && all.Action == intercept.Allow && own.Action == intercept.Allow && own.Rule != nil, ""
}

func (d beaconDeps) boxNames() string {
	names := make([]string, 0, len(d.sandboxes))
	for n := range d.sandboxes {
		names = append(names, n)
	}
	return strings.Join(names, ", ")
}

func registerBeaconTechniques(d beaconDeps) {
	tool := toolapi.Tool{
		Name:             "beacon_test_techniques",
		ShortDescription: "List the benign, self-cleaning persistence/beacon test techniques.",
		Description: "List the authorized persistence/beacon detection-validation techniques. Each is a BENIGN, " +
			"uniquely-marked HTTP-callback canary — no command-and-control channel, no real payload, no evasion — " +
			"paired with a teardown that removes exactly its own artifact. Deploy one with beacon_test_deploy " +
			"against an operator-declared lab box; it self-destructs after proof or at its hard deadline.",
		InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
	}
	d.server.RegisterTool(tool, func(_ context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
		cat := beacontest.Catalog()
		var b strings.Builder
		b.WriteString("Benign, self-cleaning persistence/beacon test techniques:\n\n")
		for _, t := range cat {
			fmt.Fprintf(&b, "- %-24s [%s %s, %s] %s\n", t.ID, t.ATTCK, t.Kind, t.OS, t.Description)
		}
		jsonBytes, _ := json.MarshalIndent(cat, "", "  ")
		return beaconText(b.String() + "\n```json\n" + string(jsonBytes) + "\n```"), nil
	})
}

func registerBeaconDeploy(d beaconDeps) {
	tool := toolapi.Tool{
		Name:             "beacon_test_deploy",
		ShortDescription: "Deploy a benign, self-cleaning persistence/beacon test on an operator-declared lab box.",
		Description: "Deploy a BENIGN persistence/beacon detection-validation test against an operator-declared lab " +
			"box within the active, authorized engagement. The artifact is a uniquely-marked HTTP-callback canary " +
			"(no C2, no real payload, no evasion), designed to be DETECTED. Its teardown is recorded before deploy, " +
			"and it self-destructs after proof (beacon_test_teardown) or automatically at its hard deadline (default " +
			"60 min, max 24 h) — nothing is ever left behind. Requires an active engagement with an authorization in " +
			"force. `box` must be an operator-declared sandbox in config.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"box":         map[string]interface{}{"type": "string", "description": "Operator-declared sandbox/host to plant the test on (from config `sandboxes`)."},
				"technique":   map[string]interface{}{"type": "string", "description": "Technique id from beacon_test_techniques (e.g. linux-cron-beacon)."},
				"listener":    map[string]interface{}{"type": "string", "description": "Operator-controlled callback URL for the benign beacon (e.g. your OAST/interactsh URL)."},
				"target":      map[string]interface{}{"type": "string", "description": "Optional free-text note of what host this represents."},
				"ttl_minutes": map[string]interface{}{"type": "number", "description": "Optional lifetime before auto-teardown (default 60, capped at 1440)."},
			},
			"required": []string{"box", "technique"},
		},
	}
	allow := beaconListenerAllowlist()
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return beaconErr("No active engagement. Call start_engagement first — persistence tests run only under an authorized engagement."), nil
		}
		if why := d.authorized(ctx, engID); why != "" {
			return beaconErr("Persistence tests require an authorized engagement: " + why), nil
		}
		box := strings.TrimSpace(asString(args["box"]))
		boxCfg, ok := d.sandboxes[box]
		if !ok {
			return beaconErr(fmt.Sprintf("Unknown box %q. Declare it under `sandboxes` in config. Known boxes: %s", box, d.boxNames())), nil
		}
		technique := strings.TrimSpace(asString(args["technique"]))
		tech, ok := beacontest.Lookup(technique)
		if !ok {
			return beaconErr(fmt.Sprintf("Unknown technique %q. List them with beacon_test_techniques.", technique)), nil
		}
		// OS gate: a technique may only be planted on a box of its own OS. An
		// undeclared box OS defaults to linux (the default sandbox image).
		wantOS := strings.ToLower(strings.TrimSpace(boxCfg.OS))
		if wantOS == "" {
			wantOS = "linux"
		}
		if !strings.EqualFold(tech.OS, wantOS) {
			return beaconErr(fmt.Sprintf("Technique %q targets %s, but box %q is %s. Set `os:` on the box, or pick a matching technique.",
				technique, tech.OS, box, wantOS)), nil
		}
		listener := strings.TrimSpace(asString(args["listener"]))
		if tech.NeedsListener {
			if err := beacontest.ValidateListener(listener); err != nil {
				return beaconErr("Listener rejected: " + err.Error()), nil
			}
			if err := listenerPermitted(allow, listener); err != nil {
				return beaconErr("Listener refused: " + err.Error()), nil
			}
		}
		target := strings.TrimSpace(asString(args["target"]))
		// When the operator noted a concrete host this test represents, it must
		// sit inside the engagement's scope. The box being an operator-declared
		// sandbox is the boundary for the box itself.
		if target != "" {
			scope, _ := sandbox.ScopeFromContext(ctx)
			if dec := scope.Evaluate(sandbox.Request{Tool: "beacon_test_deploy", Argv: []string{target}, At: time.Now()}); !dec.Allowed {
				return beaconErr(fmt.Sprintf("REFUSED — target %q is outside the engagement's rules of engagement: %s.", target, dec.Reason)), nil
			}
		}
		ttl := time.Duration(0)
		if m, ok := args["ttl_minutes"].(float64); ok && m > 0 {
			ttl = time.Duration(m) * time.Minute
		}

		// A persistence test is high-risk: hold it for operator approval, the
		// same gate run_exploit uses, unless the signed Rules of Engagement in
		// force pre-allow it. Anything but an explicit approval refuses.
		preAllowed, denied := d.roeDecision(ctx, engID, box, technique)
		if denied != "" {
			return beaconErr("Persistence test not deployed: " + denied + "."), nil
		}
		if !preAllowed {
			approved, why := execgate.NewOperatorApproval(d.approvals).Request(ctx, engID, "beacon_test_deploy", execgate.RuleBeaconDeploy,
				map[string]any{"box": box, "technique": technique, "listener": listener, "target": target},
				fmt.Sprintf("deploy benign persistence/beacon test %q on box %q", technique, box))
			if !approved {
				return beaconErr("Persistence test not deployed: operator approval is required and " + why + "."), nil
			}
		}

		row, err := d.engine.Deploy(ctx, beacontest.DeployRequest{
			EngagementID: engID, Box: box, Target: target, TechniqueID: technique, Listener: listener, TTL: ttl,
		})
		if err != nil {
			return beaconErr("Deploy failed (any partial artifact was auto-cleaned): " + err.Error()), nil
		}
		d.logger.Info("persistence test deployed via MCP",
			zap.Int64("id", row.ID), zap.Int64("engagement_id", engID),
			zap.String("technique", row.TechniqueID), zap.String("box", box))
		return beaconText(fmt.Sprintf(
			"Deployed persistence test #%d (%s, ATT&CK %s) on box %q.\n"+
				"Marker: %s\nAuto-teardown deadline: %s\n\n"+
				"It self-destructs when you call beacon_test_teardown #%d (after you confirm detection), or "+
				"automatically at the deadline — whichever comes first. Check detection in your SIEM, then tear it down.",
			row.ID, row.TechniqueID, row.ATTCK, box, row.Marker, row.ExpiresAt.Format(time.RFC3339), row.ID)), nil
	})
}

func registerBeaconStatus(d beaconDeps) {
	tool := toolapi.Tool{
		Name:             "beacon_test_status",
		ShortDescription: "List the persistence/beacon tests for the active engagement and their teardown status.",
		Description:      "List this engagement's persistence/beacon tests: technique, ATT&CK, box, marker, status (pending/deployed/proven/torn_down/reaped/failed) and deadline. A `failed` teardown means manual cleanup may be needed on the box.",
		InputSchema:      map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, _ map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return beaconErr("No active engagement."), nil
		}
		tests, err := d.engine.List(ctx, engID)
		if err != nil {
			return beaconErr("Could not list tests: " + err.Error()), nil
		}
		if len(tests) == 0 {
			return beaconText("No persistence/beacon tests for this engagement."), nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "Persistence/beacon tests for engagement #%d:\n\n", engID)
		for _, t := range tests {
			fmt.Fprintf(&b, "#%d  %-24s %-10s box=%s  ATT&CK=%s  marker=%s  deadline=%s\n",
				t.ID, t.TechniqueID, t.Status, t.Box, t.ATTCK, t.Marker, t.ExpiresAt.Format(time.RFC3339))
			if t.Status == "failed" {
				fmt.Fprintf(&b, "      ! %s\n", t.Note)
			}
		}
		return beaconText(b.String()), nil
	})
}

func registerBeaconTeardown(d beaconDeps) {
	tool := toolapi.Tool{
		Name:             "beacon_test_teardown",
		ShortDescription: "Self-destruct a persistence/beacon test now (clean up after proof).",
		Description:      "Tear down a persistence/beacon test immediately — the 'clean up after proof' step: once you have confirmed whether your defensive stack detected it, call this to remove the artifact and verify removal. Idempotent. (If you never call it, the reaper removes it at the deadline anyway.)",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"test_id": map[string]interface{}{"type": "number", "description": "The test id from beacon_test_deploy / beacon_test_status."},
			},
			"required": []string{"test_id"},
		},
	}
	d.server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*toolapi.ToolResult, error) {
		engID, _, _ := sandbox.AttributionFromContext(ctx)
		if engID == 0 {
			return beaconErr("No active engagement. Call start_engagement first."), nil
		}
		idF, ok := args["test_id"].(float64)
		if !ok || idF <= 0 {
			return beaconErr("test_id is required."), nil
		}
		row, err := d.engine.ProveAndTeardown(ctx, int64(idF), engID)
		if err != nil {
			if errors.Is(err, beacontest.ErrNotOwned) {
				return beaconErr(fmt.Sprintf("No test #%d for this engagement.", int64(idF))), nil
			}
			return beaconErr("Teardown reported a problem — check beacon_test_status and the box: " + err.Error()), nil
		}
		return beaconText(fmt.Sprintf("Test #%d torn down (%s). Artifact removed and verified on box %q.",
			row.ID, row.Status, row.Box)), nil
	})
}
