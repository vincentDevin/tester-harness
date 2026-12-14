package execgate

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"strconv"
	"strings"

	"tester-harness/internal/config"
	"tester-harness/internal/sandbox"
)

// paramWorkspacePath is a parameter that names a file in the sandbox's
// workspace: relative to it, or absolute under it. Operator inputs such as a
// descriptor set or a client certificate reach a tool this way, and only
// this way: the path goes in argv, never the file's content.
const paramWorkspacePath = "workspace-path"

// sandboxWorkspace is where a sandbox's tools run and keep their files.
const sandboxWorkspace = "/workspace"

// workspacePaths returns args with each workspace-path parameter's value
// cleaned, or an error naming the first that leaves the workspace or could
// be read as a flag. A sandbox's workspace is all such a path may name, so
// a tool running on the harness host may take none.
func (e *Executor) workspacePaths(ctx context.Context, tool *config.ToolConfig, args map[string]any) (map[string]any, error) {
	out, cloned := args, false
	for _, p := range tool.Parameters {
		v, set := args[p.Name]
		if p.Type != paramWorkspacePath || !set || v == nil {
			continue
		}
		s, ok := v.(string)
		if !ok {
			return nil, fmt.Errorf("%s must be a path, not %T", p.Name, v)
		}
		if sandbox.DeriveTransport(e.sandboxFor(ctx)) == sandbox.TransportLocal {
			return nil, fmt.Errorf("%s names a file in the sandbox's workspace, and this tool would run on the harness host", p.Name)
		}
		delim := ""
		if p.Format == "repeated-flag" {
			delim = p.Delimiter
			if delim == "" {
				delim = ";"
			}
		}
		tokens := []string{s}
		if delim != "" {
			tokens = strings.Split(s, delim)
		}
		cleaned := make([]string, 0, len(tokens))
		for _, tok := range tokens {
			if tok = strings.TrimSpace(tok); tok == "" {
				continue
			}
			c, err := workspacePath(tok)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p.Name, err)
			}
			cleaned = append(cleaned, c)
		}
		if len(cleaned) == 0 {
			return nil, fmt.Errorf("%s names no file", p.Name)
		}
		if !cloned {
			out, cloned = maps.Clone(args), true
		}
		out[p.Name] = strings.Join(cleaned, delim)
	}
	return out, nil
}

// paramBounds refuses a numeric parameter outside its min or max.
func paramBounds(tool *config.ToolConfig, args map[string]any) error {
	for _, p := range tool.Parameters {
		v, set := args[p.Name]
		if (p.Min == nil && p.Max == nil) || !set || v == nil {
			continue
		}
		var n float64
		switch x := v.(type) {
		case float64:
			n = x
		case int:
			n = float64(x)
		case string:
			var err error
			if n, err = strconv.ParseFloat(strings.TrimSpace(x), 64); err != nil {
				return fmt.Errorf("%s must be a number, not %q", p.Name, x)
			}
		default:
			return fmt.Errorf("%s must be a number, not %T", p.Name, v)
		}
		if p.Min != nil && n < *p.Min {
			return fmt.Errorf("%s is %v, under its minimum %v", p.Name, n, *p.Min)
		}
		if p.Max != nil && n > *p.Max {
			return fmt.Errorf("%s is %v, over its maximum %v", p.Name, n, *p.Max)
		}
	}
	return nil
}

// workspacePath cleans p, a path in the workspace.
func workspacePath(p string) (string, error) {
	switch {
	case strings.ContainsFunc(p, func(r rune) bool { return r < ' ' || r == 0x7f }):
		return "", errors.New("a path has no control characters")
	case strings.HasPrefix(p, "-"):
		return "", fmt.Errorf("%q could be read as a flag", p)
	}
	c := path.Clean(p)
	if path.IsAbs(c) {
		if !strings.HasPrefix(c, sandboxWorkspace+"/") {
			return "", fmt.Errorf("%q is outside the workspace %s", p, sandboxWorkspace)
		}
		return c, nil
	}
	if c == ".." || strings.HasPrefix(c, "../") || c == "." {
		return "", fmt.Errorf("%q names no file in the workspace", p)
	}
	return c, nil
}
