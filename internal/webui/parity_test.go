package webui

import (
	"strconv"
	"strings"
	"testing"

	"tester-harness/internal/overtness"
	"tester-harness/internal/report"
	"tester-harness/internal/roe"
)

// The console's hand-kept lists must name everything the backend offers, or
// a capability ships without its console surface.
func TestConsoleListsMatchTheBackend(t *testing.T) {
	read := func(name string) string {
		t.Helper()
		b, err := distFS.ReadFile("dist/js/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	reports := read("reports.js")
	for _, p := range report.NewCoreReporter().Profiles() {
		if !strings.Contains(reports, "["+strconv.Quote(p)+",") {
			t.Errorf("the report renderer does not offer the %s profile (reports.js REPORT_PROFILES)", p)
		}
	}
	clauses := read("roe-clauses.js")
	for _, c := range roe.DangerousClasses {
		if !strings.Contains(clauses, "["+strconv.Quote(c)+",") {
			t.Errorf("the RoE editor does not offer the %s class (roe-clauses.js DANGEROUS_CLASSES)", c)
		}
	}
	for _, mode := range overtness.Modes() {
		if !strings.Contains(clauses, "["+strconv.Quote(mode)+",") {
			t.Errorf("the RoE editor does not offer the %s overtness mode (roe-clauses.js OVERTNESS_MODES)", mode)
		}
	}
}
