package opsecprofile

import (
	"strings"
	"testing"
)

func TestToolScopeInventoryIsCompleteAndUnique(t *testing.T) {
	list := ToolScopeIndicators()
	if len(list) < 10 {
		t.Fatalf("inventory has %d entries, want the full Tool-scope set", len(list))
	}
	validKinds := map[string]bool{
		IndicatorUserAgent: true, IndicatorURIPath: true, IndicatorHeader: true,
		IndicatorDNSName: true, IndicatorArtifactName: true, IndicatorTiming: true, IndicatorH2Fingerprint: true,
	}
	seen := map[string]bool{}
	for _, ind := range list {
		if ind.ID == "" || ind.Kind == "" || ind.Signal == "" || ind.Default == "" || ind.Control == "" || ind.Code == "" {
			t.Errorf("incomplete inventory entry: %+v", ind)
		}
		if seen[ind.ID] {
			t.Errorf("duplicate inventory id %q", ind.ID)
		}
		seen[ind.ID] = true
		if !validKinds[ind.Kind] {
			t.Errorf("%s: unknown kind %q", ind.ID, ind.Kind)
		}
	}
	for _, id := range []string{
		"web-tool-user-agent", "native-grpc-probe-user-agent", "native-grpc-probe-method",
		"screenshot-browser-user-agent", "native-h2-engine-fingerprint", "http-deconfliction-header",
		"beacon-callback-marker", "beacon-artifact-names", "payload-artifact-names", "poc-temp-path",
		"oast-callback-domain", "scan-rhythm",
	} {
		if !seen[id] {
			t.Errorf("inventory is missing %q", id)
		}
	}
	list[0].ID = "mutated"
	if ToolScopeIndicators()[0].ID == "mutated" {
		t.Error("ToolScopeIndicators returned the internal slice")
	}
	if !strings.Contains(list[0].Control, "") {
		t.Fatal("unreachable")
	}
}
