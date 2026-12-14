package serve

import (
	"slices"
	"testing"

	"tester-harness/internal/sandbox"
)

func TestConfiguredVantages(t *testing.T) {
	t.Parallel()
	got := configuredVantages(map[string]sandbox.Config{
		"a": {Zone: "dmz"},
		"b": {Zone: "internal"},
		"c": {Zone: "dmz"},
		"d": {ContainerName: "box-7"},
		"e": {},
	})
	if want := []string{"default", "dmz", "internal", "sandbox:box-7"}; !slices.Equal(got, want) {
		t.Fatalf("configuredVantages = %v, want %v", got, want)
	}
	if got := configuredVantages(nil); len(got) != 0 {
		t.Errorf("no sandboxes = %v, want none", got)
	}
}
