package builtin

import (
	"context"
	"strings"
	"testing"
	"time"

	"go.uber.org/zap"

	"tester-harness/internal/bounty"
	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
)

// A finding of a class the engagement's bounty program excludes is recorded
// with a warning; list_authorizations shows the program it comes from.
func TestRecordVulnerabilityWarnsOnAnExcludedClass(t *testing.T) {
	t.Parallel()
	pool := covAPool(t)
	ctx := context.Background()
	authz := pgdb.NewAuthorizations(pool)
	srv := mcp.NewServer(zap.NewNop())
	registerVulnerabilityTool(vulnerabilityDeps{server: srv, engagements: covAEngagements(pool), authz: authz, logger: zap.NewNop()})
	registerListAuthorizations(srv, authz)

	doc := `{"format": "tester-harness-program", "version": 1, "program": {"name": "Example Corp",
		"in_scope": [{"type": "wildcard", "value": "*.example.com"}], "excluded_vulnerability_types": ["Self-XSS"]}}`
	_, scope, err := bounty.Import(bounty.FormatNeutral, strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	from, until := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
	auth, _, err := authz.Create(ctx, pgdb.CreateAuthorizationInput{Title: "Example Corp program", ClientName: "Example Corp",
		Document: []byte(doc), AttestedBy: "op", Scope: &scope, ProgramFormat: bounty.FormatNeutral, ValidFrom: &from, ValidUntil: &until})
	if err != nil {
		t.Fatal(err)
	}
	boundCtx, eng := covABound(t, pool, "bounty", "shop.example.com", `{"hostnames": ["shop.example.com"]}`)
	if _, _, err := covAEngagements(pool).SetAuthorization(ctx, eng.ID, auth.ID, nil); err != nil {
		t.Fatal(err)
	}

	record := func(ctx context.Context, title, vulnType string) string {
		t.Helper()
		text, isErr := covACall(t, srv, ctx, mcp.ToolRecordVulnerability, map[string]any{
			"title": title, "severity": "low", "vulnerability_type": vulnType, "target": "https://shop.example.com/search",
		})
		if isErr || !strings.Contains(text, "Finding recorded against engagement") {
			t.Fatalf("record %s = %v %q", title, isErr, text)
		}
		return text
	}
	if text := record(boundCtx, "Self-XSS in search", "self_xss"); !strings.Contains(text, `excludes "Self-XSS" findings`) {
		t.Errorf("an excluded class = %q, want the warning", text)
	}
	if text := record(boundCtx, "SQL injection in search", "SQL Injection"); strings.Contains(text, "WARNING") {
		t.Errorf("an eligible class = %q, want no warning", text)
	}
	bareCtx, _ := covABound(t, pool, "bare", "shop.example.com", `{}`)
	if text := record(bareCtx, "Self-XSS again", "self-xss"); strings.Contains(text, "WARNING") {
		t.Errorf("no authorization = %q, want no warning", text)
	}

	text, isErr := covACall(t, srv, ctx, mcp.ToolListAuthorizations, map[string]any{})
	if isErr || !strings.Contains(text, "Self-XSS") || !strings.Contains(text, "parser_version") {
		t.Errorf("list_authorizations = %v %q, want the program", isErr, text)
	}
}

func TestExcludedNoteDegrades(t *testing.T) {
	t.Parallel()
	closed, err := pgdb.New(context.Background(), covADSN(t), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	closed.Close()
	for name, note := range map[string]string{
		"no store":       excludedNote(context.Background(), nil, 1, "self-xss", zap.NewNop()),
		"no type":        excludedNote(context.Background(), pgdb.NewAuthorizations(closed), 1, " ", zap.NewNop()),
		"a failed store": excludedNote(context.Background(), pgdb.NewAuthorizations(closed), 1, "self-xss", zap.NewNop()),
	} {
		if note != "" {
			t.Errorf("%s = %q, want none", name, note)
		}
	}
}
