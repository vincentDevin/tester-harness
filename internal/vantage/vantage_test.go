package vantage

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestValidateKindAndDigest(t *testing.T) {
	for _, k := range Kinds {
		if !ValidKind(k) {
			t.Errorf("ValidKind(%q) = false", k)
		}
	}
	if ValidKind("password") {
		t.Error("unknown kind was accepted")
	}
	if got := Digest("hunter2"); len(got) != 64 {
		t.Errorf("Digest length = %d, want 64", len(got))
	}
	first, second, other := Digest("x"), Digest("x"), Digest("y")
	if first != second || first == other {
		t.Error("Digest is not deterministic/collision-free")
	}
}

func TestDigestsFromArgsFindsCredentialValuesWithoutStoringThem(t *testing.T) {
	args := map[string]any{
		"options": `{"SMBUser":"alice","SMBPass":"hunter2"}`,
		"url":     "https://app.example.com/share?token=cap-token-123",
		"nested":  map[string]any{"cookie": "session=abc123"},
	}
	raw := []string{"curl", "-H", "Authorization: Bearer SECRET-TOKEN-9", "https://app.example.com/"}
	digests := DigestsFromArgs(args, raw)
	has := map[string]bool{}
	for _, d := range digests {
		has[d] = true
	}
	for _, want := range []string{"hunter2", "cap-token-123", "abc123", "SECRET-TOKEN-9"} {
		if !has[Digest(want)] {
			t.Errorf("candidate digests missing the value %q", want)
		}
	}
	if has[Digest("hunter2")] && strings.Contains(strings.Join(digests, ","), "hunter2") {
		t.Error("candidate digests must not contain the plaintext")
	}
	if got := DigestsFromArgs(nil, nil); len(got) != 0 {
		t.Errorf("empty args = %v, want none", got)
	}
	// A huge argument list is bounded.
	var many []string
	for i := 0; i < maxCandidates+100; i++ {
		many = append(many, "value-"+string(rune('a'+i%26))+"-"+strings.Repeat("x", i%10+3))
	}
	if got := DigestsFromArgs(nil, many); len(got) > maxCandidates {
		t.Errorf("candidate count = %d, want <= %d", len(got), maxCandidates)
	}
}

func TestCrossVantage(t *testing.T) {
	matches := []Artifact{{ID: 1, Vantage: "kl"}, {ID: 2, Vantage: "la"}, {ID: 3, Vantage: "kl"}}
	got := CrossVantage(matches, "la")
	if len(got) != 2 || got[0].ID != 1 || got[1].ID != 3 {
		t.Errorf("CrossVantage = %+v, want KL artifacts only", got)
	}
	if got := CrossVantage(matches, "kl"); len(got) != 1 || got[0].ID != 2 {
		t.Errorf("CrossVantage from kl = %+v, want only LA", got)
	}
	if got := CrossVantage(nil, "kl"); len(got) != 0 {
		t.Errorf("empty matches = %+v", got)
	}
}

func TestDigestsFromArgsWalksJSONTypesAndSkipsBlanks(t *testing.T) {
	args := map[string]any{
		"empty": "  ",
		"num":   json.Number("12345"),
		"float": float64(67890),
		"list":  []any{"nested-value", float64(24680)},
		"obj":   map[string]any{"deep": "value=secret"},
	}
	digests := DigestsFromArgs(args, []string{"token:xyz"})
	has := map[string]bool{}
	for _, d := range digests {
		has[d] = true
	}
	for _, want := range []string{"12345", "67890", "nested-value", "24680", "secret", "xyz"} {
		if !has[Digest(want)] {
			t.Errorf("missing %q in digests", want)
		}
	}
}
