package execgate

import (
	"strings"
	"testing"

	"tester-harness/internal/config"
)

func intp(v int) *int { return &v }

// joinArgv mirrors the package's existing argv-comparison idiom
// (strings.Join with "|", see executor_test.go).
func joinArgv(argv []string) string { return strings.Join(argv, "|") }

// TestBuildCommandArgsFormatMatrix is the table the June arg-audit was
// missing: one case per param.Format branch of buildCommandArgs
// . The repeated-flag and nmap scan_type cases already have
// dedicated tests in executor_test.go and are not duplicated here.
func TestBuildCommandArgsFormatMatrix(t *testing.T) {
	e := setupTestExecutor(t)

	tests := []struct {
		name string
		tool config.ToolConfig
		args map[string]interface{}
		want string
	}{
		{
			name: "flag format emits flag then value",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "url", Type: "string", Flag: "-u", Format: "flag"},
			}},
			args: map[string]interface{}{"url": "http://x"},
			want: "-u|http://x",
		},
		{
			name: "flag format with empty string value emits the bare flag",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "url", Type: "string", Flag: "-u", Format: "flag"},
			}},
			args: map[string]interface{}{"url": ""},
			want: "-u", // value half skipped when formatted value is empty — pinned as-is
		},
		{
			name: "empty format defaults to flag",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "url", Type: "string", Flag: "-u"},
			}},
			args: map[string]interface{}{"url": "http://x"},
			want: "-u|http://x",
		},
		{
			name: "combined format emits flag=value as one token",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "out", Type: "string", Flag: "-o", Format: "combined"},
			}},
			args: map[string]interface{}{"out": "report.txt"},
			want: "-o=report.txt",
		},
		{
			name: "combined format without a flag degrades to bare value",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "out", Type: "string", Format: "combined"},
			}},
			args: map[string]interface{}{"out": "report.txt"},
			want: "report.txt",
		},
		{
			name: "template format substitutes {flag} {value} and splits on fields",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "wordlist", Type: "string", Flag: "-w", Format: "template", Template: "{flag} {value}"},
			}},
			args: map[string]interface{}{"wordlist": "rockyou.txt"},
			want: "-w|rockyou.txt",
		},
		{
			name: "template format substitutes {name}",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "depth", Type: "int", Format: "template", Template: "--{name}={value}"},
			}},
			args: map[string]interface{}{"depth": 3},
			want: "--depth=3",
		},
		{
			name: "template format with empty template falls back to flag+value",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "wordlist", Type: "string", Flag: "-w", Format: "template"},
			}},
			args: map[string]interface{}{"wordlist": "rockyou.txt"},
			want: "-w|rockyou.txt",
		},
		{
			name: "unknown format appends the bare value",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "x", Type: "string", Flag: "-x", Format: "mystery"},
			}},
			args: map[string]interface{}{"x": "v"},
			want: "v",
		},
		{
			name: "position 0 lands after fixed args and before flags",
			tool: config.ToolConfig{Name: "gobuster", Command: "gobuster", Args: []string{"dir"}, Parameters: []config.ParameterConfig{
				{Name: "mode", Type: "string", Position: intp(0), Format: "positional"},
				{Name: "url", Type: "string", Flag: "-u", Format: "flag"},
			}},
			args: map[string]interface{}{"mode": "fuzz", "url": "http://x"},
			want: "dir|fuzz|-u|http://x",
		},
		{
			name: "positional gaps preserve order (positions 1 and 3, no 2)",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "third", Type: "string", Position: intp(3)},
				{Name: "first", Type: "string", Position: intp(1)},
			}},
			args: map[string]interface{}{"first": "a", "third": "b"},
			want: "a|b",
		},
		{
			name: "optional positional missing with default uses the default",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "level", Type: "string", Position: intp(1), Default: "normal"},
			}},
			args: map[string]interface{}{},
			want: "normal",
		},
		{
			name: "optional positional missing without default is skipped",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "level", Type: "string", Position: intp(1)},
				{Name: "after", Type: "string", Position: intp(2)},
			}},
			args: map[string]interface{}{"after": "z"},
			want: "z",
		},
		{
			name: "ports value loses embedded spaces (nmap quirk)",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "ports", Type: "string", Flag: "-p", Format: "flag"},
			}},
			args: map[string]interface{}{"ports": "80,443, 22"},
			want: "-p|80,443,22",
		},
		{
			name: "additional_args split and appended last",
			tool: config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
				{Name: "url", Type: "string", Flag: "-u", Format: "flag"},
				{Name: "additional_args", Type: "string"},
			}},
			args: map[string]interface{}{"url": "http://x", "additional_args": `-H "User-Agent: scanner" -v`},
			want: "-u|http://x|-H|User-Agent: scanner|-v",
		},
		{
			name: "scan_type on a non-nmap tool keeps fixed args and appends",
			tool: config.ToolConfig{Name: "masscan", Command: "masscan", Args: []string{"--rate", "100"}, Parameters: []config.ParameterConfig{
				{Name: "target", Type: "string", Position: intp(0)},
				{Name: "scan_type", Type: "string"},
			}},
			args: map[string]interface{}{"target": "10.0.0.1", "scan_type": "-sS"},
			want: "--rate|100|10.0.0.1|-sS",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := e.buildCommandArgs(tt.tool.Name, &tt.tool, tt.args)
			if joinArgv(got) != tt.want {
				t.Errorf("argv = %q, want %q", joinArgv(got), tt.want)
			}
		})
	}
}

// TestBuildCommandArgsBoolCoercion pins the bool-param coercion
// . Truthy values of any wire type emit the bare flag;
// falsy (or unrecognized-string) values omit it entirely — a bool flag
// never receives a literal value argument.
//
// Pin updated with the fix (was BUG(P2-13)): the float64/int/string
// branches used to declare `ok` with `:=`, shadowing the outer `ok`, so
// every non-native-bool fell through to the flag-format switch and
// rendered as ["-v","false"]. The shadow is gone; these rows now pin the
// behavior the code's comments always documented as intended.
func TestBuildCommandArgsBoolCoercion(t *testing.T) {
	e := setupTestExecutor(t)
	tool := config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
		{Name: "verbose", Type: "bool", Flag: "-v"},
	}}

	tests := []struct {
		name  string
		value interface{}
		want  string
	}{
		{"bool true emits bare flag", true, "-v"},
		{"bool false emits nothing", false, ""},
		{"float64 nonzero emits bare flag", float64(1), "-v"},
		{"float64 zero emits nothing", float64(0), ""},
		{"int nonzero emits bare flag", 2, "-v"},
		{"int zero emits nothing", 0, ""},
		{"string true emits bare flag", "true", "-v"},
		{"string 1 emits bare flag", "1", "-v"},
		{"string yes emits bare flag", "yes", "-v"},
		{"string false emits nothing", "false", ""},
		{"string junk emits nothing", "banana", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := e.buildCommandArgs("t", &tool, map[string]interface{}{"verbose": tt.value})
			if joinArgv(got) != tt.want {
				t.Errorf("argv = %q, want %q", joinArgv(got), tt.want)
			}
		})
	}
}

// TestBuildCommandArgsMissingRequired pins the empty-argv error signal:
// a missing required param (flag or positional) makes buildCommandArgs
// return []string{}, which ExecuteTool turns into the missing-parameters
// error result.
func TestBuildCommandArgsMissingRequired(t *testing.T) {
	e := setupTestExecutor(t)

	flagTool := config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
		{Name: "url", Type: "string", Flag: "-u", Required: true},
	}}
	if got := e.buildCommandArgs("t", &flagTool, map[string]interface{}{}); len(got) != 0 {
		t.Errorf("argv = %v, want empty (missing required flag param)", got)
	}

	posTool := config.ToolConfig{Name: "t", Command: "t", Parameters: []config.ParameterConfig{
		{Name: "target", Type: "string", Position: intp(1), Required: true},
	}}
	if got := e.buildCommandArgs("t", &posTool, map[string]interface{}{}); len(got) != 0 {
		t.Errorf("argv = %v, want empty (missing required positional param)", got)
	}
}

// TestBuildCommandArgsGenericBranch pins the no-Parameters fallback: fixed
// Args first, then every entry of the args map as "--key value" pairs
// (map iteration order is unspecified, so membership is asserted, not
// order), with the _tool_name bookkeeping key skipped.
func TestBuildCommandArgsGenericBranch(t *testing.T) {
	e := setupTestExecutor(t)
	tool := config.ToolConfig{Name: "t", Command: "t", Args: []string{"-base"}}

	got := e.buildCommandArgs("t", &tool, map[string]interface{}{
		"alpha":      "one",
		"beta":       2,
		"_tool_name": "t",
	})

	if len(got) != 5 {
		t.Fatalf("argv = %v (len %d), want 5 tokens: -base + 2 key/value pairs, _tool_name skipped", got, len(got))
	}
	if got[0] != "-base" {
		t.Errorf("argv[0] = %q, want fixed arg -base first", got[0])
	}
	joined := joinArgv(got)
	if !strings.Contains(joined, "--alpha|one") {
		t.Errorf("argv %q missing --alpha|one pair", joined)
	}
	if !strings.Contains(joined, "--beta|2") {
		t.Errorf("argv %q missing --beta|2 pair (non-string values render via %%v)", joined)
	}
	if strings.Contains(joined, "_tool_name") {
		t.Errorf("argv %q must not contain the _tool_name bookkeeping key", joined)
	}
}
