package scenario

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"tester-harness/internal/config"
)

// The fixture tool catalog is the harness's single stub, and it is deliberately
// placed at the outermost edge of the system: the tool process.
//
// Everything the product does with a tool call — resolve it in the catalog,
// coerce and format its parameters, build the argument vector, evaluate the RoE
// policy, mask secrets, dispatch, capture output, record the run, store the
// output as evidence — happens for real. Only the binary at the end of the
// pipe is fake.
//
// Stubbing higher up (a fake Executor, a fake ToolResult) would be easier and
// would test almost nothing: the bugs this harness is meant to catch live in
// argv construction and gate evaluation, which a higher stub skips entirely.

// argvSeparator terminates one invocation's argv record in the log file.
//
// ASCII RS (record separator) rather than a newline: arguments can and do
// contain newlines — a payload, a multi-line config, a JSON blob passed to
// metasploit — and a newline-delimited log would silently split one argument
// into two, corrupting exactly the assertion this file exists to support.
const argvSeparator = "\x1e"

// fixtureTools generates a runnable tool catalog for a scenario.
//
// Each distinct tool named by a StepTool gets one shell script. The script
// appends the argv it received to a shared log and prints the canned output for
// the invocation it is on, so a scenario can call the same tool repeatedly with
// different results.
type fixtureTools struct {
	dir     string
	argvLog string

	mu sync.Mutex
	// calls counts invocations per tool, so the Nth call to a tool gets the Nth
	// stub the scenario declared for it.
	calls map[string]int
}

// newFixtureTools writes the scripts for a scenario into dir and returns the
// tool configs to hand to the executor.
func newFixtureTools(dir string, sc Scenario) (*fixtureTools, []config.ToolConfig, error) {
	ft := &fixtureTools{
		dir:     dir,
		argvLog: filepath.Join(dir, "argv.log"),
		calls:   map[string]int{},
	}

	// Create the log up front so a scenario in which nothing runs still reads
	// cleanly as "no invocations" rather than failing on a missing file.
	if err := os.WriteFile(ft.argvLog, nil, 0o600); err != nil {
		return nil, nil, fmt.Errorf("scenario: create argv log: %w", err)
	}

	// Group each tool's stubs in step order.
	stubs := map[string][]Stub{}
	var order []string
	// A declared tool always gets a fixture, even when only a gated builtin
	// dispatches to it — otherwise run_exploit would find no metasploit to call.
	for _, ts := range sc.Tools {
		if _, seen := stubs[ts.Name]; !seen {
			order = append(order, ts.Name)
			stubs[ts.Name] = nil
		}
	}
	for _, st := range sc.Steps {
		// Only steps expected to reach a process contribute a stub. A denied
		// approval that still consumed one would shift every later invocation's
		// canned output by one, which is a confusing way to fail.
		if !st.ExpectsDispatch() {
			continue
		}
		tool := st.DispatchTarget()
		if _, seen := stubs[tool]; !seen {
			order = append(order, tool)
		}
		stubs[tool] = append(stubs[tool], st.Stub)
	}

	specs := map[string]ToolSpec{}
	for _, ts := range sc.Tools {
		specs[ts.Name] = ts
	}

	var out []config.ToolConfig
	for _, name := range order {
		path := filepath.Join(dir, "tool-"+sanitizeToolName(name))
		if err := os.WriteFile(path, []byte(fixtureScript(ft.argvLog, stubs[name])), 0o700); err != nil { //nolint:gosec // G306: a fixture script must be executable; owner-only
			return nil, nil, fmt.Errorf("scenario: write fixture for %s: %w", name, err)
		}

		spec, declared := specs[name]
		out = append(out, config.ToolConfig{
			Name:             name,
			Command:          path,
			Enabled:          true,
			ShortDescription: "scenario fixture for " + name,
			Description:      "Scenario fixture. Records its argv and prints canned output.",
			Parameters:       fixtureParams(spec, declared),
			// Fixtures exit non-zero on purpose: a failed run is evidence too.
			// Without an allow-list the executor would treat every scripted
			// failure as an error rather than as the scenario's point. A
			// scenario may narrow this by declaring its own.
			AllowedExitCodes: firstNonEmpty(spec.AllowedExitCodes, []int{0, 1, 2}),
		})
	}
	return ft, out, nil
}

// fixtureParams converts a scenario's declared parameter schema into the real
// config type, or falls back to a single permissive pass-through argument.
//
// The fallback exists so a scenario can name any tool the policy engine cares
// about — the high-risk classification is keyed on tool NAME — without having
// to reproduce that tool's real parameter schema just to prove it was blocked.
func fixtureParams(spec ToolSpec, declared bool) []config.ParameterConfig {
	if !declared || len(spec.Params) == 0 {
		return []config.ParameterConfig{{
			Name:        "additional_args",
			Type:        "string",
			Description: "Arguments passed through to the fixture, verbatim.",
			Format:      "positional",
			Position:    new(0),
		}}
	}
	out := make([]config.ParameterConfig, 0, len(spec.Params))
	for _, p := range spec.Params {
		pType := p.Type
		if pType == "" {
			pType = "string"
		}
		out = append(out, config.ParameterConfig{
			Name:        p.Name,
			Type:        pType,
			Description: "scenario parameter",
			Required:    p.Required,
			Default:     p.Default,
			Flag:        p.Flag,
			Position:    p.Position,
			Format:      p.Format,
			Template:    p.Template,
			Delimiter:   p.Delimiter,
			Sensitive:   p.Sensitive,
		})
	}
	return out
}

func firstNonEmpty[T any](a, b []T) []T {
	if len(a) > 0 {
		return a
	}
	return b
}

// sanitizeToolName makes a tool name safe as a file name. Tool names are
// config-controlled rather than user input, but a scenario is a file somebody
// writes by hand and "../" in a tool name should not escape the temp dir.
func sanitizeToolName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	if b.Len() == 0 {
		return "unnamed"
	}
	return b.String()
}

// fixtureScript renders the shell script for one tool.
//
// POSIX sh rather than bash: the script runs via exec.CommandContext on
// whatever the host provides, and the harness has no business requiring bash to
// be present.
func fixtureScript(argvLog string, stubs []Stub) string {
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	b.WriteString("# Generated by internal/scenario. Records argv, prints canned output.\n")

	// Record argv first, so an invocation is logged even when the stub exits
	// non-zero. An assertion about what we handed a tool must not depend on the
	// tool having succeeded.
	fmt.Fprintf(&b, "{ for a in \"$@\"; do printf '%%s\\n' \"$a\"; done; printf '%%s\\n' '%s'; } >> %s\n",
		argvSeparator, shellQuote(argvLog))

	// A per-tool call counter lets repeated calls to the same tool return
	// different output. The counter file lives beside the script.
	fmt.Fprintf(&b, "n=$(cat \"$0.n\" 2>/dev/null || echo 0)\n")
	fmt.Fprintf(&b, "n=$((n+1))\n")
	fmt.Fprintf(&b, "printf '%%s' \"$n\" > \"$0.n\"\n")

	// A fixture standing in for a generator honours "-o <path>" as the real
	// one does: the canned output is also written to that file.
	b.WriteString("out=; prev=; for a in \"$@\"; do [ \"$prev\" = -o ] && out=$a; prev=$a; done\n")

	b.WriteString("case \"$n\" in\n")
	for i, s := range stubs {
		fmt.Fprintf(&b, "%d)\n", i+1)
		if s.Output != "" {
			fmt.Fprintf(&b, "  printf '%%s' %s\n", shellQuote(s.Output))
			fmt.Fprintf(&b, "  [ -n \"$out\" ] && printf '%%s' %s > \"$out\"\n", shellQuote(s.Output))
		}
		if s.Stderr != "" {
			fmt.Fprintf(&b, "  printf '%%s' %s >&2\n", shellQuote(s.Stderr))
		}
		fmt.Fprintf(&b, "  exit %d\n  ;;\n", s.ExitCode)
	}
	// More calls than the scenario declared stubs for is a scenario bug, and it
	// must be loud: silently returning empty output would show up much later as
	// a mysteriously missing piece of evidence.
	b.WriteString("*)\n  printf 'scenario fixture: unexpected extra invocation (%s)\\n' \"$n\" >&2\n  exit 97\n  ;;\nesac\n")
	return b.String()
}

// shellQuote renders s as a single-quoted POSIX shell word.
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// invocations parses the argv log into one []string per tool invocation, in the
// order they happened.
func (ft *fixtureTools) invocations() ([][]string, error) {
	ft.mu.Lock()
	defer ft.mu.Unlock()

	f, err := os.Open(ft.argvLog)
	if err != nil {
		return nil, fmt.Errorf("scenario: read argv log: %w", err)
	}
	defer f.Close()

	var (
		all  [][]string
		cur  []string
		scan = bufio.NewScanner(f)
	)
	// Arguments can be large (a payload, a wordlist path list); the default
	// 64KiB token limit is too small to rely on.
	scan.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for scan.Scan() {
		line := scan.Text()
		if line == argvSeparator {
			// A tool invoked with no arguments records an empty argv, which is
			// a real and distinct observation — append cur even when nil.
			all = append(all, cur)
			cur = nil
			continue
		}
		cur = append(cur, line)
	}
	if err := scan.Err(); err != nil {
		return nil, fmt.Errorf("scenario: scan argv log: %w", err)
	}
	return all, nil
}
