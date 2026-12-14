package builtin

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"

	pgdb "tester-harness/internal/database/postgres"
	"tester-harness/internal/mcp"
)

func TestParsePoCTechnique(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in string
		id int64
		ok bool
	}{
		{"poc:7", 7, true},
		{"poc: 7", 7, true},
		{"metasploit/module", 0, false},
		{"poc:", 0, false},
		{"poc:0", 0, false},
		{"poc:-1", 0, false},
		{"poc:abc", 0, false},
		{"", 0, false},
	} {
		id, ok := parsePoCTechnique(tc.in)
		if id != tc.id || ok != tc.ok {
			t.Errorf("parsePoCTechnique(%q) = (%d,%v), want (%d,%v)", tc.in, id, ok, tc.id, tc.ok)
		}
	}
}

func TestPoCName(t *testing.T) {
	t.Parallel()
	if got := pocName(pgdb.PoCArtifact{CVEID: " CVE-2021-44228 "}); got != "PoC CVE-2021-44228" {
		t.Errorf("with CVE = %q", got)
	}
	if got := pocName(pgdb.PoCArtifact{ID: 9}); got != "PoC #9" {
		t.Errorf("without CVE = %q", got)
	}
}

func TestPoCRunCommandLanguages(t *testing.T) {
	t.Parallel()
	cases := map[string]struct {
		lang string
		want string
	}{
		"python":  {"python", "python3 "},
		"shell":   {"sh", "sh "},
		"c":       {"c", "cc "},
		"go":      {"go", "go run "},
		"unknown": {"perl", "sh "},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			cmd := pocRunCommand(context.Background(), pgdb.PoCArtifact{Language: tc.lang, Body: "echo hi"}, "app.example.com")
			if !strings.Contains(cmd, "base64 -d") {
				t.Errorf("command does not write the body: %q", cmd)
			}
			if !strings.Contains(cmd, tc.want) {
				t.Errorf("command %q does not run via %q", cmd, tc.want)
			}
			if !strings.Contains(cmd, "'app.example.com'") {
				t.Errorf("command does not pass the target: %q", cmd)
			}
		})
	}
	if got := shellQuoteArg("a'b"); got != `'a'\''b'` {
		t.Errorf("shellQuoteArg = %q", got)
	}
	if got := int64OrZero(nil); got != 0 {
		t.Errorf("int64OrZero(nil) = %d", got)
	}
	if got := int64OrZero(int64ptr(4)); got != 4 {
		t.Errorf("int64OrZero(4) = %d", got)
	}
}

func TestPoCToolsWithoutPostgresOrEngagement(t *testing.T) {
	t.Parallel()
	srv := mcp.NewServer(zap.NewNop())
	registerPoCTools(pocDeps{server: srv, logger: zap.NewNop()})
	ctx := context.Background()

	res, _, err := srv.CallTool(ctx, toolDraftPoC, map[string]any{"language": "python", "body": "x"})
	if err != nil || !res.IsError {
		t.Fatalf("draft without store = %+v, %v", res, err)
	}
	res, _, err = srv.CallTool(ctx, toolSubmitPoC, map[string]any{"poc_id": 1})
	if err != nil || !res.IsError {
		t.Fatalf("submit without store = %+v, %v", res, err)
	}
	res, _, err = srv.CallTool(ctx, toolListPoCs, map[string]any{})
	if err != nil || !res.IsError {
		t.Fatalf("list without store = %+v, %v", res, err)
	}
}

func TestRegisterPoCToolsNilServer(t *testing.T) {
	t.Parallel()
	registerPoCTools(pocDeps{}) // nil server, nil logger: returns without panic
}

func TestSourceRefsArg(t *testing.T) {
	t.Parallel()
	if refs, err := sourceRefsArg(nil); err != "" || refs != nil {
		t.Errorf("nil = %v, %q", refs, err)
	}
	if refs, err := sourceRefsArg("not-a-list"); err != "" || refs != nil {
		t.Errorf("non-list = %v, %q", refs, err)
	}
	if refs, err := sourceRefsArg([]any{"https://example.com/1", "CVE-2021-44228"}); err != "" || len(refs) != 2 || refs[0] != "https://example.com/1" {
		t.Errorf("valid = %v, %q", refs, err)
	}
	if _, err := sourceRefsArg([]any{42}); !strings.Contains(err, "non-empty strings") {
		t.Errorf("non-string element = %q", err)
	}
	if _, err := sourceRefsArg([]any{"  "}); !strings.Contains(err, "non-empty strings") {
		t.Errorf("blank element = %q", err)
	}
}

func int64ptr(n int64) *int64 { return &n }
