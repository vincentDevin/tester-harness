package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// cmdSetup registers the harness as an MCP server in the clients installed on
// this machine. HTTP is the default transport; the token is written inline
// because a client's background service usually does not inherit a shell
// export, and the file is chmod 0600.
func (a *app) cmdSetup(rest []string) int {
	fs := a.flags("setup")
	scope := fs.String("scope", "project", "project|global")
	out := fs.String("out", "", "write the generic JSON snippet here instead of stdout")
	dry := fs.Bool("dry-run", false, "show what would be written")
	var clients stringList
	fs.Var(&clients, "client", "clientele: opencode|claude|cursor|generic|all (repeatable)")
	if !a.parse(fs, rest) {
		return 2
	}
	ctx, cancel := a.timeout()
	defer cancel()
	if *dry {
		ck := a.client
		if ck == "" {
			ck = "th_<minted-on-first-run>"
		}
		a.ui.note("would register tester-harness at %s/mcp (%s scope, key %s)", a.baseURL, *scope, mask(ck))
	} else {
		ck, err := a.ensureClientKey(ctx)
		if err != nil {
			a.ui.fail("%v", err)
			return 1
		}
		a.client = ck
	}
	chosen := []string(clients)
	if len(chosen) == 0 {
		chosen = detectClients()
	}
	if a.runSetupWith(*scope, chosen, *out, *dry) {
		return 0
	}
	return 1
}

func (a *app) runSetup(scope string, clients []string) error {
	if !a.runSetupWith(scope, clients, "", false) {
		return fmt.Errorf("setup incomplete")
	}
	return nil
}

func (a *app) runSetupWith(scope string, clients []string, out string, dry bool) bool {
	url := strings.TrimRight(a.baseURL, "/") + "/mcp"
	if len(clients) == 0 {
		clients = detectClients()
	}
	ok := true
	var expanded []string
	for _, c := range clients {
		if c == "all" {
			expanded = append(expanded, "opencode", "claude", "cursor", "generic")
			continue
		}
		expanded = append(expanded, c)
	}
	for _, c := range expanded {
		var path string
		var err error
		switch c {
		case "opencode":
			path, err = a.setupOpenCode(scope, url, dry)
		case "claude":
			path, err = a.setupClaude(scope, url, dry)
		case "cursor":
			path, err = a.setupCursor(scope, url, dry)
		case "generic":
			path, err = a.setupGeneric(url, out, dry)
		default:
			a.ui.warn("unknown client %q", c)
			ok = false
			continue
		}
		if err != nil {
			a.ui.warn("%s: %v", c, err)
			ok = false
			continue
		}
		if path != "" {
			a.ui.ok("%s: %s", c, path)
		}
	}
	if ok {
		a.ui.note("restart the client (or its background service) so it reloads the MCP config")
	}
	return ok
}

func detectClients() []string {
	var out []string
	if _, err := exec.LookPath("opencode"); err == nil {
		out = append(out, "opencode")
	}
	if _, err := exec.LookPath("claude"); err == nil {
		out = append(out, "claude")
	}
	if home, err := os.UserHomeDir(); err == nil {
		if st, err := os.Stat(filepath.Join(home, ".cursor")); err == nil && st.IsDir() {
			out = append(out, "cursor")
		}
	}
	if len(out) == 0 {
		out = []string{"generic"}
	}
	return out
}

// setupOpenCode prefers the CLI (it understands JSONC with comments); the file
// fallback only writes a plain JSON config.
func (a *app) setupOpenCode(scope, url string, dry bool) (string, error) {
	if exe, err := exec.LookPath("opencode"); err == nil {
		args := []string{"mcp", "add", "tester-harness"}
		if scope == "global" {
			args = append(args, "--global")
		}
		args = append(args, "--url", url, "--header", "Authorization=Bearer "+a.client)
		if dry {
			return "opencode mcp add (dry run)", nil
		}
		cmd := exec.Command(exe, args...) //nolint:gosec // G204: the client CLI is resolved with exec.LookPath
		cmd.Dir = a.root
		if out, err := cmd.CombinedOutput(); err != nil {
			return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
		}
		path := filepath.Join(a.root, ".opencode", "opencode.jsonc")
		if scope == "global" {
			if dir, err := os.UserConfigDir(); err == nil {
				path = filepath.Join(dir, "opencode", "opencode.jsonc")
			}
		}
		_ = os.Chmod(path, 0o600)
		return path, nil
	}
	path := filepath.Join(a.root, "opencode.json")
	if scope == "global" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(dir, "opencode", "opencode.json")
	}
	if err := mergeJSONFile(path, func(doc map[string]any) {
		mcpDoc := objectAt(doc, "mcp")
		servers := objectAt(mcpDoc, "servers")
		servers["tester-harness"] = map[string]any{
			"type": "remote", "url": url,
			"headers": map[string]any{"Authorization": "Bearer " + a.client},
		}
	}, dry); err != nil {
		return "", err
	}
	return path, nil
}

func (a *app) setupClaude(scope, url string, dry bool) (string, error) {
	var path string
	if scope == "global" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(home, ".claude.json")
	} else {
		path = filepath.Join(a.root, ".mcp.json")
	}
	if err := mergeJSONFile(path, func(doc map[string]any) {
		servers := objectAt(doc, "mcpServers")
		servers["tester-harness"] = map[string]any{
			"type": "http", "url": url,
			"headers": map[string]any{"Authorization": "Bearer " + a.client},
		}
	}, dry); err != nil {
		return "", err
	}
	return path, nil
}

func (a *app) setupCursor(scope, url string, dry bool) (string, error) {
	var path string
	if scope == "global" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		path = filepath.Join(home, ".cursor", "mcp.json")
	} else {
		path = filepath.Join(a.root, ".cursor", "mcp.json")
	}
	if err := mergeJSONFile(path, func(doc map[string]any) {
		servers := objectAt(doc, "mcpServers")
		servers["tester-harness"] = map[string]any{
			"url":     url,
			"headers": map[string]any{"Authorization": "Bearer " + a.client},
		}
	}, dry); err != nil {
		return "", err
	}
	return path, nil
}

func (a *app) setupGeneric(url, out string, dry bool) (string, error) {
	snippet := map[string]any{
		"mcpServers": map[string]any{
			"tester-harness": map[string]any{
				"type":    "http",
				"url":     url,
				"headers": map[string]any{"Authorization": "Bearer " + a.client},
			},
		},
	}
	raw, _ := json.MarshalIndent(snippet, "", "  ")
	if out != "" && !dry {
		if err := os.MkdirAll(filepath.Dir(out), 0o750); err != nil && filepath.Dir(out) != "." {
			return "", err
		}
		if err := os.WriteFile(out, append(raw, '\n'), 0o600); err != nil {
			return "", err
		}
		return out, nil
	}
	if !dry {
		a.ui.line(string(raw))
	}
	return "stdout", nil
}

// mergeJSONFile updates a JSON file without clobbering unrelated settings.
func mergeJSONFile(path string, mutate func(map[string]any), dry bool) error {
	if dry {
		return nil
	}
	doc := map[string]any{}
	if raw, err := os.ReadFile(path); err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &doc); err != nil {
			return fmt.Errorf("%s is not plain JSON (%w); edit it by hand or use the client's own mcp add", path, err)
		}
	}
	mutate(doc)
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil && filepath.Dir(path) != "." {
		return err
	}
	if err := os.WriteFile(path, append(raw, '\n'), 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

func objectAt(doc map[string]any, key string) map[string]any {
	if v, ok := doc[key].(map[string]any); ok {
		return v
	}
	m := map[string]any{}
	doc[key] = m
	return m
}
