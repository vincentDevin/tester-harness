package learning

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// TestSurfacesEnumerated pins the search space: five tunable surfaces, nine
// immutable safety surfaces, and no overlap.
func TestSurfacesEnumerated(t *testing.T) {
	t.Parallel()
	want := []string{SurfaceCatalogueProfile, SurfaceDetectionTemplates, SurfaceDiscoveryProfiles,
		SurfaceRetestTemplates, SurfaceToolHeuristics}
	if got := Surfaces(); !reflect.DeepEqual(got, want) {
		t.Errorf("surfaces = %v, want %v", got, want)
	}
	for _, s := range Surfaces() {
		if !Tunable(s) {
			t.Errorf("%q is listed but not tunable", s)
		}
	}
	immutable := Immutable()
	if len(immutable) != 9 {
		t.Errorf("immutable = %v, want nine surfaces", immutable)
	}
	for _, s := range immutable {
		if Tunable(s) {
			t.Errorf("immutable surface %q is tunable", s)
		}
	}
}

// TestApply pins the patch language: set and remove at an object path, creating
// missing objects, and refusing malformed changes.
func TestApply(t *testing.T) {
	t.Parallel()
	base := json.RawMessage(`{"weights":{"sqli":1},"profiles":{"quick":["a"]}}`)
	for name, tc := range map[string]struct {
		doc    json.RawMessage
		change Change
		want   string
	}{
		"set a weight":          {base, Change{Op: "set", Path: []string{"weights", "sqli"}, Value: 0.8}, `{"profiles":{"quick":["a"]},"weights":{"sqli":0.8}}`},
		"set a new layer":       {base, Change{Op: "set", Path: []string{"weights", "xss"}, Value: 1.2}, `{"profiles":{"quick":["a"]},"weights":{"sqli":1,"xss":1.2}}`},
		"set into a new object": {nil, Change{Op: "set", Path: []string{"weights", "sqli"}, Value: 1}, `{"weights":{"sqli":1}}`},
		"remove":                {base, Change{Op: "remove", Path: []string{"weights", "sqli"}}, `{"profiles":{"quick":["a"]},"weights":{}}`},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := Apply(tc.doc, tc.change)
			if err != nil {
				t.Fatalf("Apply = %v", err)
			}
			var want, have any
			if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(got, &have); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(have, want) {
				t.Errorf("Apply = %s, want %s", got, tc.want)
			}
		})
	}

	for name, change := range map[string]Change{
		"no path":        {Op: "set", Value: 1},
		"empty part":     {Op: "set", Path: []string{"a", " "}, Value: 1},
		"unknown op":     {Op: "merge", Path: []string{"a"}},
		"set no value":   {Op: "set", Path: []string{"a"}},
		"through a leaf": {Op: "set", Path: []string{"scalar", "child"}, Value: 1},
	} {
		t.Run("refuse "+name, func(t *testing.T) {
			if _, err := Apply(json.RawMessage(`{"scalar":1}`), change); err == nil {
				t.Errorf("Apply(%+v) = nil, want an error", change)
			}
		})
	}
	if _, err := Apply(json.RawMessage(`[1]`), Change{Op: "set", Path: []string{"a"}, Value: 1}); err == nil {
		t.Error("a non-object surface was patched")
	}
}

// TestDerive pins the two rules, their thresholds and determinism.
func TestDerive(t *testing.T) {
	t.Parallel()
	lowSignal := func(eng, n int64) EngagementFacts {
		facts := EngagementFacts{EngagementID: eng}
		for i := int64(0); i < n; i++ {
			facts.Findings = append(facts.Findings, FindingFact{Class: "SQL Injection", Severity: "low", Priority: "track"})
		}
		return facts
	}
	engagements := []EngagementFacts{lowSignal(1, 2), lowSignal(2, 2)}
	got := Derive(engagements)
	if len(got) != 1 {
		t.Fatalf("Derive = %+v, want one demotion", got)
	}
	c := got[0]
	if c.Surface != SurfaceCatalogueProfile || c.Cue != "class:sql-injection" {
		t.Errorf("candidate = %+v, want a catalogue demotion for the normalized class", c)
	}
	if c.Change.Op != "set" || !reflect.DeepEqual(c.Change.Path, []string{"weights", "sql-injection"}) {
		t.Errorf("change = %+v, want a weight set", c.Change)
	}
	if c.Evidence.Occurrences != 4 || len(c.Evidence.Engagements) != 2 || c.Evidence.ActAttend != 0 {
		t.Errorf("evidence = %+v, want four occurrences across two engagements", c.Evidence)
	}
	if again := Derive(engagements); !reflect.DeepEqual(again, got) {
		t.Error("Derive is not deterministic")
	}
	if c.Fingerprint() == "" || c.Fingerprint() != got[0].Fingerprint() {
		t.Error("fingerprint is empty or unstable")
	}

	// Below the engagement threshold nothing fires.
	if got := Derive([]EngagementFacts{lowSignal(1, 5)}); len(got) != 0 {
		t.Errorf("one engagement derived %+v, want nothing", got)
	}
	// Below the occurrence threshold nothing fires.
	if got := Derive([]EngagementFacts{lowSignal(1, 1), lowSignal(2, 1)}); len(got) != 0 {
		t.Errorf("two occurrences derived %+v, want nothing", got)
	}

	// Mostly actionable promotes instead, and the weight is raised.
	actionable := []EngagementFacts{
		{EngagementID: 3, Findings: []FindingFact{
			{Class: "rce", Priority: "act"}, {Class: "rce", Priority: "attend"},
			{Class: "rce", Priority: "track"}, {Class: "rce"}}},
		{EngagementID: 4, Findings: []FindingFact{{Class: "rce", Priority: "act"}}},
	}
	got = Derive(actionable)
	if len(got) != 1 || got[0].Evidence.Rule != "promote-actionable" {
		t.Fatalf("Derive = %+v, want one promotion", got)
	}
	if got[0].Change.Value != 1.2 {
		t.Errorf("promotion value = %v, want 1.2", got[0].Change.Value)
	}

	// An empty class is ignored, and several candidates sort by fingerprint.
	mixed := []EngagementFacts{
		{EngagementID: 5, Findings: []FindingFact{
			{Class: "", Priority: "track"}, {Class: "sqli"}, {Class: "sqli"}, {Class: "xss"}}},
		{EngagementID: 6, Findings: []FindingFact{{Class: "sqli"}, {Class: "xss"}, {Class: "xss"}}},
	}
	got = Derive(mixed)
	if len(got) != 2 {
		t.Fatalf("Derive(mixed) = %d candidates, want 2", len(got))
	}
	if got[0].Fingerprint() > got[1].Fingerprint() {
		t.Error("candidates are not sorted by fingerprint")
	}
}

// TestDefaultSurfaces pins that every tunable surface has a seedable document.
func TestDefaultSurfaces(t *testing.T) {
	t.Parallel()
	defaults := DefaultSurfaces()
	for _, s := range Surfaces() {
		doc, ok := defaults[s]
		if !ok {
			t.Errorf("surface %q has no compiled default", s)
			continue
		}
		var v any
		if err := json.Unmarshal(doc, &v); err != nil {
			t.Errorf("default %q is not JSON: %v", s, err)
		}
		if _, ok := v.(map[string]any); !ok {
			t.Errorf("default %q is not a JSON object", s)
		}
	}
	for s := range defaults {
		if !strings.HasPrefix(s, "") || !Tunable(s) {
			t.Errorf("default for %q is not a tunable surface", s)
		}
	}
}
