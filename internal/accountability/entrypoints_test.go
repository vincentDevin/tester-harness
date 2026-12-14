package accountability

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// The accountability floor is wired at the composition root, and there is no
// config switch for any floor component. This is the build/CI guard: it fails
// if a source file reads a disabling REQUIRE_* flag, if a cmd entrypoint builds
// a tool executor without serve.Setup, or if serve.Setup stops verifying and
// recording the floor.
func TestEveryEngagementEntrypointUsesTheFloor(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	oldFlags := map[string]bool{
		"REQUIRE_ENGAGEMENT": true, "REQUIRE_ROE": true, "REQUIRE_AUTHORIZATION": true,
		"REQUIRE_OPERATOR_SIGNATURE": true, "REQUIRE_CLIENT_KEY": true,
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			name := d.Name()
			if name == ".git" || name == ".worktrees" || name == ".opencode" || name == "vendor" || strings.HasPrefix(name, ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if !strings.HasPrefix(rel, "cmd"+string(filepath.Separator)) && !strings.HasPrefix(rel, "internal"+string(filepath.Separator)) {
			return nil
		}
		file, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			return perr
		}
		files[rel] = file
		return nil
	})
	if err != nil {
		t.Fatalf("scan source: %v", err)
	}
	for rel, file := range files {
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			v, _ := strconv.Unquote(lit.Value)
			if oldFlags[v] {
				t.Errorf("%s reads/writes floor flag %q; the floor has no configuration switch", rel, v)
			}
			return true
		})
	}

	// Every cmd entrypoint that composes the harness must go through
	// serve.Setup, which enforces the floor; and no cmd entrypoint may build
	// the MCP server/executor directly around it.
	for rel, file := range files {
		if !strings.HasPrefix(rel, "cmd"+string(filepath.Separator)) {
			continue
		}
		importsServe, importsTools := false, false
		for _, imp := range file.Imports {
			p, _ := strconv.Unquote(imp.Path.Value)
			switch p {
			case "tester-harness/internal/serve":
				importsServe = true
			case "tester-harness/internal/mcp", "tester-harness/internal/execgate":
				importsTools = true
			}
		}
		if importsTools && !importsServe {
			t.Errorf("%s builds an engagement tool path without serve.Setup (the floor would be bypassed)", rel)
		}
		if importsServe && !hasServeSetup(file) {
			t.Errorf("%s imports internal/serve but does not call serve.Setup", rel)
		}
	}
	for _, entry := range []string{filepath.Join("cmd", "harness", "main.go"), filepath.Join("cmd", "harness-stdio", "main.go")} {
		if _, ok := files[entry]; !ok {
			t.Fatalf("missing engagement entrypoint %s", entry)
		}
		if !hasServeSetup(files[entry]) {
			t.Errorf("%s does not call serve.Setup", entry)
		}
	}

	serve := files[filepath.Join("internal", "serve", "serve.go")]
	if serve == nil {
		t.Fatal("missing internal/serve/serve.go")
	}
	var verifies, settings, registration bool
	ast.Inspect(serve, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		switch ident.Name + "." + sel.Sel.Name {
		case "accountability.Verify":
			verifies = true
		case "accountability.Settings":
			settings = true
		case "builtin.RegisterAll":
			registration = true
		}
		return true
	})
	if !verifies || !settings || !registration {
		t.Errorf("serve.Setup wiring: verify=%v settings=%v RegisterAll=%v, want all true", verifies, settings, registration)
	}
}

func hasServeSetup(file *ast.File) bool {
	found := false
	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if ok && ident.Name == "serve" && sel.Sel.Name == "Setup" {
			found = true
		}
		return true
	})
	return found
}
