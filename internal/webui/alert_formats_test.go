package webui

import (
	"regexp"
	"slices"
	"testing"

	"tester-harness/internal/alerting"
)

// The console offers exactly the formats the dispatcher implements.
func TestConsoleAlertFormatsMatchRegistry(t *testing.T) {
	t.Parallel()
	src, err := distFS.ReadFile("dist/js/view-alerts.js")
	if err != nil {
		t.Fatal(err)
	}
	sel := regexp.MustCompile(`<select id="whFmt">(.*?)</select>`).FindSubmatch(src)
	if sel == nil {
		t.Fatal("no format select in the alerts view")
	}
	var got []string
	for _, m := range regexp.MustCompile(`<option value="([^"]*)">`).FindAllSubmatch(sel[1], -1) {
		got = append(got, string(m[1]))
	}
	if !slices.Equal(got, alerting.Formats) {
		t.Errorf("console formats = %v, want %v", got, alerting.Formats)
	}
}
