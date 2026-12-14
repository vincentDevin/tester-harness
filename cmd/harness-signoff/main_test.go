package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"go/build"
	"path/filepath"
	"strings"
	"testing"

	"tester-harness/internal/attest"
)

type result struct {
	code           int
	stdout, stderr string
}

func runCLI(stdin string, args ...string) result {
	var out, errb bytes.Buffer
	code := run(args, strings.NewReader(stdin), &out, &errb)
	return result{code, out.String(), errb.String()}
}

// newKey runs keygen into a fresh private directory.
func newKey(t *testing.T) (string, publicKey) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "op.key")
	r := runCLI("", "keygen", "-out", path)
	if r.code != exitOK {
		t.Fatalf("keygen = %d: %s", r.code, r.stderr)
	}
	var pub publicKey
	if err := json.Unmarshal([]byte(r.stdout), &pub); err != nil {
		t.Fatalf("keygen output %q: %v", r.stdout, err)
	}
	return path, pub
}

func resolver(pub publicKey) attest.KeyResolver {
	raw, _ := base64.StdEncoding.DecodeString(pub.PublicKey)
	return func(kid string) (ed25519.PublicKey, bool) { return raw, kid == pub.KeyID }
}

func TestUsage(t *testing.T) {
	keyPath, _ := newKey(t)
	for name, tc := range map[string]struct {
		args []string
		code int
	}{
		"no command":      {nil, exitUsage},
		"unknown command": {[]string{"frobnicate"}, exitUsage},
		"help":            {[]string{"-h"}, exitOK},
		"command help":    {[]string{"keygen", "-h"}, exitOK},
		"unknown flag":    {[]string{"keygen", "-bogus"}, exitUsage},
		"stray operand":   {[]string{"pubkey", "-key", keyPath, "extra"}, exitUsage},
		"pubkey no key":   {[]string{"pubkey"}, exitUsage},
		"enrol no handle": {[]string{"enrol-proof", "-key", keyPath}, exitUsage},
		"enrol bad key":   {[]string{"enrol-proof", "-key", "/nonexistent", "-operator", "a"}, exitUsage},
		"keygen bad out":  {[]string{"keygen", "-out", keyPath + "/x"}, exitUsage},
	} {
		if r := runCLI("not json", tc.args...); r.code != tc.code {
			t.Errorf("%s: exit %d, want %d (%s)", name, r.code, tc.code, r.stderr)
		}
	}
	if r := runCLI("", "frobnicate"); !strings.Contains(r.stderr, "enrol-proof") {
		t.Errorf("usage does not list the commands: %s", r.stderr)
	}
}

// TestImportGraph keeps the binary dependency-light: the standard library and
// the stdlib-only signing packages, nothing else.
func TestImportGraph(t *testing.T) {
	allowed := map[string]bool{"tester-harness/internal/attest": true, "tester-harness/internal/canonjson": true}
	pkg, err := build.ImportDir(".", 0)
	if err != nil {
		t.Fatal(err)
	}
	check := func(from string, imports []string) {
		for _, path := range imports {
			if strings.HasPrefix(path, "tester-harness/") {
				if !allowed[path] {
					t.Errorf("%s imports %s; only %v may be used", from, path, allowed)
				}
				continue
			}
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") {
				t.Errorf("%s imports non-stdlib %s", from, path)
			}
		}
	}
	check("harness-signoff", pkg.Imports)
	for path := range allowed {
		dep, err := build.Import(path, ".", 0)
		if err != nil {
			t.Fatalf("import %s: %v", path, err)
		}
		for _, imp := range dep.Imports {
			if strings.HasPrefix(imp, "tester-harness/") {
				t.Errorf("%s imports %s; it must stay standard-library only", path, imp)
			}
		}
		check(path, dep.Imports)
	}
}
