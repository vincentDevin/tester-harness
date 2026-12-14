package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/testkit/pgtest"
)

func TestInterceptRulesAPI(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("pool: %v", err)
	}
	t.Cleanup(pool.Close)
	engs := pgdb.NewEngagements(pool)
	engs.SetTargets(pgdb.NewTargets(pool))
	eng, err := engs.Start(ctx, pgdb.Engagement{Name: "rules-api", Target: "rules-api.example.com", Scope: []byte(`{}`)})
	if err != nil {
		t.Fatalf("start engagement: %v", err)
	}
	h := New(Deps{InterceptRules: pgdb.NewInterceptRules(pool)}).Handler()

	// The seeded defaults are listed in evaluation order.
	rec := get(h, "/api/intercept-rules")
	var list struct {
		Items []struct {
			ID       int64  `json:"id"`
			Name     string `json:"name"`
			Action   string `json:"action"`
			BuiltIn  bool   `json:"built_in"`
			Priority int    `json:"priority"`
		} `json:"items"`
		Fallback string `json:"fallback"`
		Enforced bool   `json:"enforced"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list.Items) < 20 || !list.Enforced || list.Fallback != "high-risk" {
		t.Fatalf("list = %d %.300s", rec.Code, rec.Body.String())
	}
	if first := list.Items[0]; first.Action != "deny" || !first.BuiltIn {
		t.Errorf("first rule = %+v, want a built-in deny", first)
	}

	// Create defaults: enabled, priority 100, created by the operator.
	rec = call(h, http.MethodPost, "/api/intercept-rules",
		`{"name":"allow sqlmap here","engagement_id":`+strconv.FormatInt(eng.ID, 10)+`,"match_type":"argv","pattern":"[\"sqlmap\"]","action":"allow"}`)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body.String())
	}
	var created struct {
		ID        int64  `json:"id"`
		Enabled   bool   `json:"enabled"`
		Priority  int    `json:"priority"`
		CreatedBy string `json:"created_by"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &created)
	if !created.Enabled || created.Priority != 100 || created.CreatedBy != "operator" {
		t.Errorf("created = %s", rec.Body.String())
	}
	id := strconv.FormatInt(created.ID, 10)

	for _, bad := range []string{
		`{"name":"x","match_type":"argv","pattern":"[\"sqlmap\",\"--os-shell\"]","action":"allow"}`,
		`{"name":"x","match_type":"regex","pattern":"(","action":"deny"}`,
		`{"name":"","match_type":"tool","pattern":"nmap","action":"deny"}`,
		`{"name":"x","match_type":"tool","pattern":"nmap","action":"deny","engagement_id":999999}`,
	} {
		if rec := call(h, http.MethodPost, "/api/intercept-rules", bad); rec.Code != http.StatusBadRequest {
			t.Errorf("create %s = %d %s, want 400", bad, rec.Code, rec.Body.String())
		}
	}

	// The test endpoint matches the engine: sqlmap asks globally, and the
	// engagement's allow rule decides it for that engagement only.
	test := func(body string) map[string]any {
		t.Helper()
		rec := call(h, http.MethodPost, "/api/intercept-rules/test", body)
		if rec.Code != http.StatusOK {
			t.Fatalf("test %s = %d %s", body, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return out
	}
	if v := test(`{"tool":"sqlmap","args":["-u","http://192.0.2.5/?id=1"]}`); v["action"] != "ask" || v["rule"] != nil {
		t.Errorf("global sqlmap = %v, want a fallback ask", v)
	}
	v := test(`{"tool":"sqlmap","args":["-u","http://192.0.2.5/?id=1"],"engagement_id":` + strconv.FormatInt(eng.ID, 10) + `}`)
	if rule, _ := v["rule"].(map[string]any); v["action"] != "allow" || v["decided"] != true || rule["name"] != "allow sqlmap here" {
		t.Errorf("engagement sqlmap = %v, want the engagement's allow", v)
	}
	if v := test(`{"line":"bash -c 'rm -rf /'"}`); v["action"] != "deny" {
		t.Errorf("wrapped root delete = %v, want deny", v)
	}

	// Edit: disable it, then delete it.
	rec = call(h, http.MethodPut, "/api/intercept-rules/"+id,
		`{"name":"allow sqlmap here","enabled":false,"priority":50,"match_type":"argv","pattern":"[\"sqlmap\"]","action":"allow"}`)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"enabled":false`) || !strings.Contains(rec.Body.String(), `"priority":50`) {
		t.Fatalf("update = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodPut, "/api/intercept-rules/"+id, `{"name":"x","match_type":"tool","pattern":"[","action":"deny"}`); rec.Code != http.StatusBadRequest {
		t.Errorf("invalid update = %d, want 400", rec.Code)
	}
	if rec := call(h, http.MethodPut, "/api/intercept-rules/999999", `{"name":"x","match_type":"tool","pattern":"x","action":"deny"}`); rec.Code != http.StatusNotFound {
		t.Errorf("update missing = %d, want 404", rec.Code)
	}
	if rec := call(h, http.MethodDelete, "/api/intercept-rules/"+id, ``); rec.Code != http.StatusOK {
		t.Errorf("delete = %d %s", rec.Code, rec.Body.String())
	}
	if rec := call(h, http.MethodDelete, "/api/intercept-rules/"+id, ``); rec.Code != http.StatusNotFound {
		t.Errorf("second delete = %d, want 404", rec.Code)
	}

	// A stored rule that no longer compiles is reported, not run.
	if _, err := pool.Exec(ctx, `INSERT INTO harness.intercept_rules (name, match_type, pattern, action) VALUES ('broken', 'regex', '(', 'deny')`); err != nil {
		t.Fatalf("insert broken rule: %v", err)
	}
	if v := test(`{"line":"ls"}`); v["action"] != "deny" || v["error"] != true {
		t.Errorf("broken rule = %v, want a deny flagged as an error", v)
	}
}
