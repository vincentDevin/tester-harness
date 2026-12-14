package builtin

import (
	"strings"
	"testing"

	"tester-harness/internal/attck"
	"tester-harness/internal/attck/detgaps"
	"tester-harness/internal/attck/toolmap"
)

func TestGapInputsDefaultsToAllMappedTools(t *testing.T) {
	m := gapInputs(map[string]interface{}{})
	if len(m) != len(toolmap.All()) {
		t.Fatalf("default should cover all mapped tools, got %d want %d", len(m), len(toolmap.All()))
	}
}

func TestGapInputsToolsFilter(t *testing.T) {
	m := gapInputs(map[string]interface{}{"tools": []interface{}{"nmap", "not-a-tool"}})
	if len(m) != 1 || m["nmap"] == nil {
		t.Fatalf("tools filter should keep only mapped tools, got %v", m)
	}
}

func TestGapInputsTechniquesWinAndNormalize(t *testing.T) {
	m := gapInputs(map[string]interface{}{
		"techniques": []interface{}{"T1046", "t1003"},
		"tools":      []interface{}{"nmap"},
	})
	ids, ok := m["(requested)"]
	if !ok {
		t.Fatalf("explicit techniques should win over tools, got %v", m)
	}
	found := false
	for _, id := range ids {
		if id == "T1003" {
			found = true
		}
	}
	if !found {
		t.Errorf("technique IDs should be normalized (t1003 -> T1003), got %v", ids)
	}
}

func TestCoverageStrings(t *testing.T) {
	got := coverageStrings([]interface{}{"a", " b ", "", 3, "c"})
	if strings.Join(got, ",") != "a,b,c" {
		t.Fatalf("coverageStrings = %v, want [a b c]", got)
	}
	if coverageStrings("not-an-array") != nil {
		t.Error("non-array input should yield nil")
	}
}

func TestRenderGapReportSections(t *testing.T) {
	rep := detgaps.BuildGapReport(map[string][]string{
		"impacket": {"T1003", "T1021.002"},
	}, attck.DatasetVersion)
	out := renderGapReport(rep)
	for _, want := range []string{"BLIND SPOTS", "T1003", "COVERED", "impacket"} {
		if !strings.Contains(out, want) {
			t.Errorf("report missing %q:\n%s", want, out)
		}
	}
}

// TestFullGapReportOverAllTools prints the real report for the whole toolset so
// the purple-team output is visible in `go test -v`.
func TestFullGapReportOverAllTools(t *testing.T) {
	rep := detgaps.BuildGapReport(toolmap.All(), attck.DatasetVersion)
	if rep.TechniquesExercised == 0 || rep.BlindSpots == 0 {
		t.Fatalf("expected a mix of covered and blind techniques, got exercised=%d blind=%d",
			rep.TechniquesExercised, rep.BlindSpots)
	}
	t.Logf("\n%s", renderGapReport(rep))
}
