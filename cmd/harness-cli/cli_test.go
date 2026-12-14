// Package main is the harness-cli command: offline CLI verbs over the embedded SQLite corpus.
package main

import (
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"testing"
)

func testApp() *app {
	return &app{baseURL: defaultURL, operator: "tester", ui: newUI(os.Stdout, os.Stdin)}
}

func TestTakeGlobalsBeforeCommand(t *testing.T) {
	a := testApp()
	rest := a.takeGlobals([]string{"--json", "--url", "http://x:1", "--yes", "--client-key", "th_test", "tools"})
	if !a.jsonOut || !a.yes || a.baseURL != "http://x:1" || a.client != "th_test" {
		t.Fatalf("globals not applied: json=%v yes=%v url=%q client=%q", a.jsonOut, a.yes, a.baseURL, a.client)
	}
	if len(rest) != 1 || rest[0] != "tools" {
		t.Fatalf("rest = %v", rest)
	}
}

func TestCommandFlagsDoNotCollide(t *testing.T) {
	for _, args := range [][]string{
		{"signoff", "enrol", "--help"},
		{"signoff", "roe", "--help"},
		{"signoff", "keygen", "--help"},
		{"authz", "create", "--help"},
		{"approvals", "approve", "--help"},
		{"approvals", "deny", "--help"},
	} {
		if code := run(args); code != 2 {
			t.Errorf("run(%v) = %d, want 2 (help)", args, code)
		}
	}
}

func TestArgValueParsesTypedValues(t *testing.T) {
	cases := []struct {
		in   string
		want any
	}{
		{"true", true},
		{"false", false},
		{"null", nil},
		{`["a","b"]`, []any{"a", "b"}},
		{`{"k":1}`, map[string]any{"k": float64(1)}},
		{"http://192.0.2.1:3000/", "http://192.0.2.1:3000/"},
	}
	for _, c := range cases {
		got := argValue(c.in)
		if got == nil && c.want == nil {
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("argValue(%q) = %#v, want %#v", c.in, got, c.want)
		}
	}
}

func TestSetDotEnvValuePreservesAndSecures(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte("HARNESS_HTTP_TOKEN=admin\nOTHER=keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := setDotEnvValue(dir, "HARNESS_CLIENT_KEY", "th_abc"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if !contains(string(raw), "HARNESS_HTTP_TOKEN=admin") || !contains(string(raw), "OTHER=keep") || !contains(string(raw), "HARNESS_CLIENT_KEY=th_abc") {
		t.Fatalf("updated .env = %q", raw)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, ".env"))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf(".env mode = %04o", info.Mode().Perm())
		}
	}
	if err := setDotEnvValue(dir, "HARNESS_CLIENT_KEY", "th_def"); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(filepath.Join(dir, ".env"))
	if !contains(string(raw), "HARNESS_CLIENT_KEY=th_def") || contains(string(raw), "th_abc") {
		t.Fatalf("replaced .env = %q", raw)
	}
}

func TestParseArgsInterspersed(t *testing.T) {
	a := testApp()
	fs := a.flags("t")
	var cidrs stringList
	fs.Var(&cidrs, "cidr", "x")
	pos, ok := a.parseArgs(fs, []string{"7", "--cidr", "192.0.2.0/24", "--url", "http://x"})
	if !ok || len(pos) != 1 || pos[0] != "7" {
		t.Fatalf("pos=%v ok=%v", pos, ok)
	}
	if len(cidrs) != 1 || cidrs[0] != "192.0.2.0/24" {
		t.Fatalf("cidrs=%v", cidrs)
	}
}

func TestRequiredFields(t *testing.T) {
	schema := map[string]any{
		"required":   []any{"domain", "target"},
		"properties": map[string]any{"domain": map[string]any{"description": "the domain"}},
	}
	got := requiredFields(schema)
	if len(got) != 2 || got[0] != "domain" || got[1] != "target" {
		t.Fatalf("requiredFields = %v", got)
	}
	if d := fieldDescription(schema, "domain"); d == "" {
		t.Fatal("missing field description")
	}
}

func TestMergeJSONFilePreservesAndSecures(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers":{"keep":{"url":"x"}}}`), 0o644); err != nil {
		t.Fatal(err)
	}
	err := mergeJSONFile(path, func(doc map[string]any) {
		objectAt(doc, "mcpServers")["tester-harness"] = map[string]any{"url": "y"}
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode = %04o", info.Mode().Perm())
		}
	}
	raw, _ := os.ReadFile(path)
	if !contains(string(raw), `"keep"`) || !contains(string(raw), `"tester-harness"`) {
		t.Fatalf("merge lost a server: %s", raw)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
