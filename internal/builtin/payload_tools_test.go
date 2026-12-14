package builtin

import (
	"reflect"
	"strings"
	"testing"
)

func TestPayloadTechnique(t *testing.T) {
	t.Parallel()
	if got := payloadTechnique("windows/meterpreter/reverse_tcp", ""); got != "payload/windows/meterpreter/reverse_tcp" {
		t.Errorf("payloadTechnique(no format) = %q", got)
	}
	if got := payloadTechnique("linux/x86/shell", "elf"); got != "payload/linux/x86/shell@elf" {
		t.Errorf("payloadTechnique(with format) = %q", got)
	}
}

func TestMsfvenomArgs(t *testing.T) {
	t.Parallel()
	got := msfvenomArgs("p", "elf", map[string]any{"LPORT": 4444, "LHOST": "10.0.0.1"})
	want := []string{"-p", "p", "-f", "elf", "LHOST=10.0.0.1", "LPORT=4444"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("msfvenomArgs = %v, want %v (options appended in sorted key order)", got, want)
	}
}

func TestSortedKeys(t *testing.T) {
	t.Parallel()
	if got := sortedKeys(map[string]any{"c": 1, "a": 2, "b": 3}); !reflect.DeepEqual(got, []string{"a", "b", "c"}) {
		t.Errorf("sortedKeys = %v, want [a b c]", got)
	}
}

func TestDeconflictionRecord(t *testing.T) {
	t.Parallel()
	rec := deconflictionRecord("p", "elf", "10.0.0.5",
		map[string]any{"LHOST": "1.2.3.4", "LPORT": 9001, "X": "y"}, "abc", 42)
	for _, k := range []string{"sha256", "bytes", "payload", "format", "built_for", "generated_at", "tool"} {
		if _, ok := rec[k]; !ok {
			t.Errorf("deconflictionRecord missing key %q", k)
		}
	}
	if rec["tool"] != "tester-harness" {
		t.Errorf("tool = %v, want tester-harness", rec["tool"])
	}
	if rec["lhost"] != "1.2.3.4" || rec["lport"] != 9001 {
		t.Errorf("deconflictionRecord should copy LHOST/LPORT lowercased: %v", rec)
	}
	if _, ok := rec["x"]; ok {
		t.Error("deconflictionRecord copied a non-allowlisted option key")
	}
}

func TestHexOK(t *testing.T) {
	t.Parallel()
	if !hexOK(strings.Repeat("ab", 32)) { // 64 valid hex chars
		t.Error("hexOK(64 hex chars) = false, want true")
	}
	if hexOK(strings.Repeat("ab", 31)) { // 62 chars — wrong length
		t.Error("hexOK(62 hex chars) = true, want false")
	}
	if hexOK(strings.Repeat("zz", 32)) { // right length, not hex
		t.Error("hexOK(non-hex) = true, want false")
	}
}

func TestStringArg(t *testing.T) {
	t.Parallel()
	if stringArg("x") != "x" {
		t.Error("stringArg(string) should passthrough")
	}
	if stringArg(5) != "" {
		t.Error("stringArg(non-string) should be empty")
	}
}
