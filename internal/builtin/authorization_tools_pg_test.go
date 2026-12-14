package builtin

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
	"tester-harness/internal/testkit/pgtest"
)

type listedAuthorization struct {
	ID               int64  `json:"id"`
	Title            string `json:"title"`
	InForce          bool   `json:"in_force"`
	NotInForceReason string `json:"not_in_force_reason"`
	Assurance        string `json:"assurance"`
}

func listAuthorizations(t *testing.T, srv *mcp.Server, args map[string]interface{}) []listedAuthorization {
	t.Helper()
	res, _, err := srv.CallTool(context.Background(), mcp.ToolListAuthorizations, args)
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if res.IsError {
		t.Fatalf("list_authorizations error: %s", res.Content[0].Text)
	}
	var out struct {
		Authorizations []listedAuthorization `json:"authorizations"`
		Count          int                   `json:"count"`
	}
	if err := json.Unmarshal([]byte(res.Content[0].Text), &out); err != nil {
		t.Fatalf("decode %s: %v", res.Content[0].Text, err)
	}
	if out.Count != len(out.Authorizations) {
		t.Errorf("count = %d for %d items", out.Count, len(out.Authorizations))
	}
	return out.Authorizations
}

func TestListAuthorizationsTool(t *testing.T) {
	t.Parallel()
	dsn := pgtest.Acquire(t)
	ctx := context.Background()
	pool, err := pgdb.New(ctx, dsn, zap.NewNop())
	if err != nil {
		t.Fatalf("postgres.New: %v", err)
	}
	t.Cleanup(pool.Close)
	store := pgdb.NewAuthorizations(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerListAuthorizations(srv, store)

	now := time.Now()
	record := func(title string, from, until *time.Time) {
		t.Helper()
		if _, _, err := store.Create(ctx, pgdb.CreateAuthorizationInput{
			Title: title, ClientName: "Example Corp", Document: []byte(title),
			ValidFrom: from, ValidUntil: until, AttestedBy: "operator",
		}); err != nil {
			t.Fatalf("record %s: %v", title, err)
		}
	}
	past, recent, soon, later := now.Add(-48*time.Hour), now.Add(-time.Hour), now.Add(time.Hour), now.Add(48*time.Hour)
	record("expired", &past, &recent)
	record("open-ended", nil, nil)
	record("future", &soon, &later)

	all := listAuthorizations(t, srv, nil)
	if len(all) != 3 {
		t.Fatalf("listed %d authorizations, want 3", len(all))
	}
	byTitle := map[string]listedAuthorization{}
	for _, a := range all {
		byTitle[a.Title] = a
	}
	if a := byTitle["open-ended"]; a.Assurance != pgdb.AssuranceAttested {
		t.Errorf("typed attestation reported as %q, want attested", a.Assurance)
	}
	if !byTitle["open-ended"].InForce || byTitle["open-ended"].NotInForceReason != "" {
		t.Errorf("open-ended = %+v, want in force", byTitle["open-ended"])
	}
	if byTitle["expired"].InForce || !strings.Contains(byTitle["expired"].NotInForceReason, "expired") {
		t.Errorf("expired = %+v", byTitle["expired"])
	}
	if byTitle["future"].InForce || !strings.Contains(byTitle["future"].NotInForceReason, "does not begin") {
		t.Errorf("future = %+v", byTitle["future"])
	}

	if got := listAuthorizations(t, srv, map[string]interface{}{"in_force_only": true}); len(got) != 1 || got[0].Title != "open-ended" {
		t.Errorf("in_force_only = %+v, want only open-ended", got)
	}
	if got := listAuthorizations(t, srv, map[string]interface{}{"limit": 1}); len(got) != 1 || got[0].Title != "future" {
		t.Errorf("limit 1 = %+v, want the newest (future)", got)
	}
}

func TestListAuthorizationsWithoutStore(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerListAuthorizations(srv, nil)
	res, _, err := srv.CallTool(context.Background(), mcp.ToolListAuthorizations, nil)
	if err != nil {
		t.Fatalf("CallTool: %v", err)
	}
	if !res.IsError || !strings.Contains(res.Content[0].Text, "Postgres") {
		t.Errorf("without a store = %+v, want a Postgres error", res)
	}
}
