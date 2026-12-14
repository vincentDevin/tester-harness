package egress

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// madeTypes are the types whose values open connections: making one (a
// composite literal or new) is an outbound client. Naming the type is not.
var madeTypes = map[string]map[string]bool{
	"net/http":   {"Client": true, "Transport": true},
	"net":        {"Dialer": true},
	"crypto/tls": {"Dialer": true},
}

// usedValues are the functions and variables that open connections on any
// use.
var usedValues = map[string]map[string]bool{
	"net/http":   {"DefaultClient": true, "DefaultTransport": true, "Get": true, "Head": true, "Post": true, "PostForm": true},
	"net":        {"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "DialUnix": true},
	"crypto/tls": {"Dial": true, "DialWithDialer": true},
}

// findOutbound reports each use of an outbound construction in a file.
func findOutbound(fset *token.FileSet, f *ast.File) []string {
	names := map[string]string{} // local name -> import path
	for _, imp := range f.Imports {
		path, _ := strconv.Unquote(imp.Path.Value)
		if madeTypes[path] == nil {
			continue
		}
		name := path[strings.LastIndex(path, "/")+1:]
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = path
	}
	var found []string
	ref := func(e ast.Expr, set map[string]map[string]bool) {
		sel, ok := e.(*ast.SelectorExpr)
		if !ok {
			return
		}
		if id, ok := sel.X.(*ast.Ident); ok && set[names[id.Name]][sel.Sel.Name] {
			found = append(found, fmt.Sprintf("%s: %s.%s", fset.Position(sel.Pos()), names[id.Name], sel.Sel.Name))
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CompositeLit:
			ref(n.Type, madeTypes)
		case *ast.CallExpr:
			if id, ok := n.Fun.(*ast.Ident); ok && id.Name == "new" && len(n.Args) == 1 {
				ref(n.Args[0], madeTypes)
			}
		case *ast.SelectorExpr:
			ref(n, usedValues)
		}
		return true
	})
	return found
}

// No code that runs in the harness process opens an outbound connection
// except through this package. Binaries that run inside the sandbox are not
// covered: the sandbox egress gateway governs their traffic.
func TestOneWayOut(t *testing.T) {
	t.Parallel()
	cmd := exec.Command("go", "list", "-deps", "-f",
		`{{if not .Standard}}{{.ImportPath}}|{{.Dir}}|{{join .GoFiles ","}}{{end}}`,
		"tester-harness/cmd/harness", "tester-harness/cmd/harness-stdio")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list: %v", err)
	}
	checked := 0
	for line := range strings.SplitSeq(strings.TrimSpace(string(out)), "\n") {
		parts := strings.SplitN(line, "|", 3)
		if len(parts) != 3 || !strings.HasPrefix(parts[0], "tester-harness/") || parts[0] == "tester-harness/internal/egress" {
			continue
		}
		for name := range strings.SplitSeq(parts[2], ",") {
			if name == "" {
				continue
			}
			fset := token.NewFileSet()
			f, err := parser.ParseFile(fset, filepath.Join(parts[1], name), nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatal(err)
			}
			checked++
			for _, v := range findOutbound(fset, f) {
				t.Errorf("outbound connection outside internal/egress: %s", v)
			}
		}
	}
	if checked < 100 {
		t.Fatalf("checked only %d files; the dependency listing looks wrong", checked)
	}
}

// The detector itself finds every form it looks for, through aliases too.
func TestFindOutbound(t *testing.T) {
	t.Parallel()
	const src = `package p
import (
	h "net/http"
	"net"
	"crypto/tls"
)
func f() {
	_ = &h.Client{}
	_ = h.Transport{}
	_, _ = h.Get("http://x")
	_ = h.DefaultClient
	_, _ = net.Dial("tcp", "x:1")
	_ = net.Dialer{}
	_, _ = tls.Dial("tcp", "x:1", nil)
	_ = new(h.Client)
	_, _ = h.NewRequest("GET", "http://x", nil)
	var c *h.Client
	_ = c
}
func g(c *h.Client, d *net.Dialer) *h.Transport { return nil }`
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "p.go", src, 0)
	if err != nil {
		t.Fatal(err)
	}
	if got := findOutbound(fset, f); len(got) != 8 {
		t.Errorf("found %d, want 8 (types named in declarations are not outbound): %v", len(got), got)
	}
}
