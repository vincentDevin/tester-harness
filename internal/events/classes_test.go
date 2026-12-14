package events

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// typeConstants reads every Type* string constant declared in this package.
func typeConstants(t *testing.T) map[string]string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	fset := token.NewFileSet()
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			gd, ok := decl.(*ast.GenDecl)
			if !ok || gd.Tok != token.CONST {
				continue
			}
			for _, spec := range gd.Specs {
				vs := spec.(*ast.ValueSpec)
				for i, id := range vs.Names {
					if !strings.HasPrefix(id.Name, "Type") || i >= len(vs.Values) {
						continue
					}
					if lit, ok := vs.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
						out[id.Name], _ = strconv.Unquote(lit.Value)
					}
				}
			}
		}
	}
	return out
}

// Every event type is classified, once: a new type fails here until it is
// placed as accountability or telemetry.
func TestEveryTypeIsClassified(t *testing.T) {
	consts := typeConstants(t)
	if len(consts) < 40 {
		t.Fatalf("read only %d type constants", len(consts))
	}
	for name, typ := range consts {
		switch {
		case accountability[typ] && telemetry[typ]:
			t.Errorf("%s (%s) is both accountability and telemetry", name, typ)
		case !accountability[typ] && !telemetry[typ]:
			t.Errorf("%s (%s) is not classified", name, typ)
		}
	}
	if len(accountability)+len(telemetry) != len(consts) {
		t.Errorf("%d classified, %d declared: a class names a type that is not declared", len(accountability)+len(telemetry), len(consts))
	}
	if !IsAccountability(TypeRoESigned) || IsAccountability(TypeToolCall) {
		t.Error("IsAccountability")
	}
}
