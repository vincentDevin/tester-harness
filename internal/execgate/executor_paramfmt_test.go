package execgate

import (
	"fmt"
	"os/exec"
	"runtime"
	"testing"

	"tester-harness/internal/config"
)

// TestParseAdditionalArgs pins the quote/escape state machine that splits
// additional_args into argv tokens — a surface with a documented history of
// arg-construction bugs.
func TestParseAdditionalArgs(t *testing.T) {
	e := setupTestExecutor(t)

	tests := []struct {
		name string
		in   string
		want string
	}{
		{"empty", "", ""},
		{"simple split", "-v --depth 2", "-v|--depth|2"},
		{"tabs and newlines split", "-a\t-b\n-c", "-a|-b|-c"},
		{"double quotes preserve spaces", `-H "User-Agent: scanner"`, "-H|User-Agent: scanner"},
		{"single quotes preserve spaces", "-d 'a b c'", "-d|a b c"},
		{"escaped double quote kept literally", `-x \"quoted\"`, `-x|"quoted"`},
		{"backslash before non-quote kept", `path\to\file`, `path\to\file`},
		{"mixed quoting", `"a b" 'c d' e`, "a b|c d|e"},
		{"unclosed quote swallows the rest", "-a 'b c", "-a|b c"},
		{"quotes inside token", `--data=a"b c"d`, "--data=ab cd"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := e.parseAdditionalArgs(tt.in)
			if joinArgv(got) != tt.want {
				t.Errorf("parseAdditionalArgs(%q) = %q, want %q", tt.in, joinArgv(got), tt.want)
			}
		})
	}
}

// TestIsBackgroundCommand pins the trailing-& detector that decides the
// PID-capture branch of executeSystemCommand: only a standalone & at the
// very end (outside quotes) counts as fully-background.
func TestIsBackgroundCommand(t *testing.T) {
	e := setupTestExecutor(t)

	tests := []struct {
		name string
		in   string
		want bool
	}{
		{"empty", "", false},
		{"plain command", "nmap -sT 10.0.0.1", false},
		{"trailing ampersand", "sleep 60 &", true},
		{"trailing ampersand with spaces", "sleep 60 &   ", true},
		{"ampersand inside double quotes", `echo "a & b"`, false},
		{"ampersand inside single quotes", "echo 'a & b'", false},
		{"escaped ampersand", `echo a \& b`, false},
		{"logical and", "make && make install", false},
		{"command after ampersand runs foreground", "server & tail -f log", false},
		{"only ampersand", "&", false},
		{"glued ampersand is not standalone", "sleep 60&", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := e.isBackgroundCommand(tt.in); got != tt.want {
				t.Errorf("isBackgroundCommand(%q) = %v, want %v", tt.in, got, tt.want)
			}
		})
	}
}

// TestGetParamValue pins the lookup ladder: provided value wins; a provided
// nil is treated as absent; required-and-absent returns nil (the caller's
// error signal); optional-and-absent returns the default.
func TestGetParamValue(t *testing.T) {
	e := setupTestExecutor(t)

	optional := config.ParameterConfig{Name: "depth", Default: 3}
	required := config.ParameterConfig{Name: "target", Required: true, Default: "ignored"}

	if got := e.getParamValue(map[string]interface{}{"depth": 7}, optional); got != 7 {
		t.Errorf("provided value = %v, want 7", got)
	}
	if got := e.getParamValue(map[string]interface{}{"depth": nil}, optional); got != 3 {
		t.Errorf("provided nil = %v, want default 3 (nil treated as absent)", got)
	}
	if got := e.getParamValue(map[string]interface{}{}, optional); got != 3 {
		t.Errorf("absent optional = %v, want default 3", got)
	}
	if got := e.getParamValue(map[string]interface{}{}, required); got != nil {
		t.Errorf("absent required = %v, want nil (error signal — default deliberately NOT used)", got)
	}
}

// TestFormatParamValue pins the per-type rendering: arrays join with commas,
// objects serialize to JSON, the ports special case strips spaces, and the
// bool case renders any non-native-bool as "false" (the same quirk the
// coercion test documents).
func TestFormatParamValue(t *testing.T) {
	e := setupTestExecutor(t)

	tests := []struct {
		name  string
		param config.ParameterConfig
		value interface{}
		want  string
	}{
		{"bool native", config.ParameterConfig{Name: "v", Type: "bool"}, true, "true"},
		{"bool non-native renders false", config.ParameterConfig{Name: "v", Type: "bool"}, "true", "false"},
		{"array joins with commas", config.ParameterConfig{Name: "a", Type: "array"}, []interface{}{1, "x", true}, "1,x,true"},
		{"array non-slice falls back to %v", config.ParameterConfig{Name: "a", Type: "array"}, "already-joined", "already-joined"},
		{"object serializes to JSON", config.ParameterConfig{Name: "o", Type: "object"}, map[string]interface{}{"k": "v"}, `{"k":"v"}`},
		{"default renders via %v", config.ParameterConfig{Name: "n", Type: "int"}, 42, "42"},
		{"ports strips spaces", config.ParameterConfig{Name: "ports", Type: "string"}, "80,443, 22", "80,443,22"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := e.formatParamValue(tt.param, tt.value); got != tt.want {
				t.Errorf("formatParamValue = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestGetExitCode pins the *exec.ExitError extraction used by the
// AllowedExitCodes path: a real non-zero exit yields its code, nil and
// non-exec errors yield nil / the -1 sentinel.
func TestGetExitCode(t *testing.T) {
	if got := getExitCode(nil); got != nil {
		t.Errorf("getExitCode(nil) = %v, want nil", got)
	}
	if got := getExitCodeValue(nil); got != -1 {
		t.Errorf("getExitCodeValue(nil) = %d, want -1", got)
	}
	if got := getExitCode(fmt.Errorf("not an exit error")); got != nil {
		t.Errorf("getExitCode(plain error) = %v, want nil", got)
	}

	exitCmd := exec.Command("sh", "-c", "exit 3")
	if runtime.GOOS == "windows" {
		exitCmd = exec.Command("cmd", "/c", "exit 3")
	}
	err := exitCmd.Run()
	if err == nil {
		t.Fatal("expected the exit-3 command to fail")
	}
	code := getExitCode(err)
	if code == nil || *code != 3 {
		t.Errorf("getExitCode(exit 3) = %v, want *3", code)
	}
	if got := getExitCodeValue(err); got != 3 {
		t.Errorf("getExitCodeValue(exit 3) = %d, want 3", got)
	}
}
