package serve

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/accountability"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/sandbox"
	"tester-harness/internal/testkit/pgtest"
)

// The accountability floor cannot be turned off by configuration: even with
// every legacy switch set to false in the environment, the composed harness
// enforces all components on every entrypoint and reports them immutable.
func TestAccountabilityFloorIsImmutableAndWired(t *testing.T) {
	for _, key := range []string{"REQUIRE_ENGAGEMENT", "REQUIRE_ROE", "REQUIRE_AUTHORIZATION", "REQUIRE_OPERATOR_SIGNATURE", "REQUIRE_CLIENT_KEY"} {
		t.Setenv(key, "false")
	}
	t.Setenv("EVIDENCE_DIR", t.TempDir())
	dsn := pgtest.Acquire(t)
	cfg := fmt.Sprintf(`database:
  dsn: %q
sandbox:
  enabled: false
  allow_local: true
security:
  tools:
    - name: noop
      command: /bin/true
      description: test target tool
      enabled: true
      parameters:
        - name: target
          type: string
          required: true
          position: 0
          format: positional
`, dsn)
	h, err := Setup(context.Background(), writeConfig(t, cfg))
	if err != nil {
		t.Fatalf("Setup: %v", err)
	}
	t.Cleanup(h.Close)
	if !h.RequireClientKey {
		t.Error("the floor did not require a client key for agents")
	}

	// The floor endpoint reports every component enforced and immutable.
	rec := httptest.NewRecorder()
	h.API.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/accountability/floor", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/accountability/floor = %d %s", rec.Code, rec.Body)
	}
	var st accountability.Report
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if !st.Immutable || !st.Enforced || len(st.Components) != len(accountability.Components()) {
		t.Fatalf("floor status = %+v", st)
	}
	for _, c := range st.Components {
		if !c.Enforced || c.Configurable {
			t.Errorf("component %+v is not enforced and immutable", c)
		}
	}

	// The instance_started event records the floor settings in force.
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var payload string
	if err := pool.QueryRow(ctx, `SELECT payload::text FROM harness.activity_events WHERE event_type = 'instance_started'
		ORDER BY id DESC LIMIT 1`).Scan(&payload); err != nil {
		t.Fatalf("read instance_started: %v", err)
	}
	var recorded map[string]any
	if err := json.Unmarshal([]byte(payload), &recorded); err != nil {
		t.Fatal(err)
	}
	for k := range accountability.Settings() {
		if recorded[k] != true {
			t.Errorf("instance_started %s = %v, want true (%s)", k, recorded[k], payload)
		}
	}

	// No client authorization: refused even though REQUIRE_AUTHORIZATION=false.
	res, _, err := h.Server.CallTool(ctx, mcp.ToolStartEngagement, map[string]any{
		"name": "floor", "target": "floor.example", "scope": map[string]any{"hostnames": []any{"floor.example"}},
	})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "authorization") {
		t.Fatalf("start without authorization = %+v, %v", res, err)
	}
	auths := pgdb.NewAuthorizations(pool)
	auth, _, err := auths.Create(ctx, pgdb.CreateAuthorizationInput{
		Title: "floor", ClientName: "Example", Document: []byte("authorized scope: floor.example"), AttestedBy: "operator",
	})
	if err != nil {
		t.Fatalf("record authorization: %v", err)
	}
	res, _, err = h.Server.CallTool(ctx, mcp.ToolStartEngagement, map[string]any{
		"name": "floor", "target": "floor.example", "authorization_id": float64(auth.ID),
		"scope": map[string]any{"hostnames": []any{"floor.example"}},
	})
	if err != nil || res == nil || res.IsError {
		t.Fatalf("start with authorization = %+v, %v", res, err)
	}
	var started struct {
		ID     int64  `json:"id"`
		Status string `json:"status"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &started); err != nil || started.ID == 0 {
		t.Fatalf("start response = %q (%v)", res.Content[0].Text, err)
	}
	if started.Status != pgdb.EngagementPlanned {
		t.Errorf("started status = %q, want planned (REQUIRE_ROE=false must not disable planned)", started.Status)
	}

	// The operator signature requirement is wired on the REST surface too:
	// an unsigned terminal send is refused with the floor rule.
	body := `{"command":"id","by":"alice"}`
	path := fmt.Sprintf("/api/engagements/%d/terminal/engagement-%d/send", started.ID, started.ID)
	rec = httptest.NewRecorder()
	h.API.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(body)))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "accountability floor") {
		t.Errorf("unsigned terminal send = %d %s, want 403 naming the accountability floor", rec.Code, rec.Body)
	}

	// Unbound calls are refused (REQUIRE_ENGAGEMENT=false ignored), and a
	// planned engagement's target-touching call is refused until its RoE is
	// signed (REQUIRE_ROE=false ignored).
	res, _, err = h.Server.CallTool(ctx, "noop", map[string]any{"target": "floor.example"})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "needs an engagement") {
		t.Errorf("unbound target tool = %+v, %v; want no_engagement refusal", res, err)
	}
	b := sandbox.NewBinding()
	sandbox.BindTo(b, started.ID, "", "floor.example", sandbox.EngagementState{
		Planned: true,
		Scope:   sandbox.Scope{Hostnames: []string{"floor.example"}},
	})
	res, _, err = h.Server.CallTool(sandbox.WithBinder(ctx, b), "noop", map[string]any{"target": "floor.example"})
	if err != nil || res == nil || !res.IsError || !strings.Contains(res.Content[0].Text, "Rules of Engagement are not signed") {
		t.Errorf("planned engagement call = %+v, %v; want roe_unsigned refusal", res, err)
	}
}
