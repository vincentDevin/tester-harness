package httpapi

import (
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// Every /api/ route this package registers is in the OpenAPI spec the docs
// page serves, and the spec names no route it does not register: a route
// cannot ship undocumented, nor linger in the docs once it is gone.
func TestEveryRouteIsDocumented(t *testing.T) {
	t.Parallel()
	registered := registeredRoutes(t)
	if len(registered) < 100 {
		t.Fatalf("found %d routes: the scan no longer sees how they are registered", len(registered))
	}
	raw, err := os.ReadFile(filepath.Join("..", "webui", "dist", "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for path, ops := range spec.Paths {
		for method := range ops {
			switch method {
			case "get", "post", "put", "patch", "delete":
				documented[strings.ToUpper(method)+" "+path] = true
			}
		}
	}
	for route := range registered {
		if !documented[route] {
			t.Errorf("%s is registered but not in openapi.json", route)
		}
	}
	for route := range documented {
		if !registered[route] {
			t.Errorf("openapi.json documents %s, which is not registered", route)
		}
	}
}

// registeredRoutes reads the patterns this package's non-test files register
// on a mux, as "METHOD /api/path", with a trailing wildcard's "..." dropped.
func registeredRoutes(t *testing.T) map[string]bool {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	out := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) == 0 {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			lit, isLit := call.Args[0].(*ast.BasicLit)
			if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") || !isLit || lit.Kind != token.STRING {
				return true
			}
			pattern, _ := strconv.Unquote(lit.Value)
			method, path, hasMethod := strings.Cut(pattern, " ")
			if !hasMethod {
				t.Errorf("%s registers %q without a method", fset.Position(lit.Pos()), pattern)
				return true
			}
			if strings.HasPrefix(path, "/api/") {
				out[method+" "+strings.ReplaceAll(path, "...", "")] = true
			}
			return true
		})
	}
	return out
}
