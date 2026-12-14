package opsecprofile

import (
	"context"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/governor"
)

func TestRank(t *testing.T) {
	for want, name := range []string{"off", "normal", "Stealth", " paranoid "} {
		if got := Rank(name); got != want {
			t.Errorf("Rank(%q) = %d, want %d", name, got, want)
		}
	}
	if Rank("loud") != -1 || Rank("") != -1 {
		t.Error("unknown/empty names must rank -1")
	}
}

func TestStrictest(t *testing.T) {
	cases := []struct {
		name     string
		cands    []Candidate
		wantName string
		wantSrc  string
	}{
		{"none", nil, PostureOff, SourceDefault},
		{"only unknown", []Candidate{{"loud", SourceRole}, {"", SourceEngagement}}, PostureOff, SourceDefault},
		{"role only", []Candidate{{"normal", SourceRole}}, PostureNormal, SourceRole},
		{"engagement stricter", []Candidate{{"normal", SourceRole}, {"stealth", SourceEngagement}}, PostureStealth, SourceEngagement},
		{"role stricter than engagement", []Candidate{{"paranoid", SourceRole}, {"off", SourceEngagement}}, PostureParanoid, SourceRole},
		{"tie keeps first", []Candidate{{"stealth", SourceEngagement}, {"stealth", SourceRole}}, PostureStealth, SourceEngagement},
		{"explicit off", []Candidate{{"off", SourceEngagement}}, PostureOff, SourceEngagement},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, src := Strictest(tc.cands...)
			if p.Name != tc.wantName || src != tc.wantSrc {
				t.Errorf("Strictest = %s from %q, want %s from %q", p.Name, src, tc.wantName, tc.wantSrc)
			}
		})
	}
}

func TestBindAppliesPacingAndUA(t *testing.T) {
	t.Setenv(EnvOpsec, "")
	t.Setenv(EnvUserAgent, "")
	stealth, _ := PostureFor(PostureStealth)
	ctx := Bind(context.Background(), stealth, SourceEngagement)
	if ua := EffectiveUserAgent(ctx); ua == "" || !strings.HasPrefix(ua, "Mozilla/5.0 (") {
		t.Errorf("UA = %q, want a generated browser identity", ua)
	}
	if p, src, ok := EffectiveFromContext(ctx); !ok || p.Name != PostureStealth || src != SourceEngagement {
		t.Errorf("effective = %s %q %v", p.Name, src, ok)
	}
	// Pacing reaches the governor: a second call on one engagement waits.
	g := governor.New(governor.Config{}, nil)
	if err := g.Gate(ctx, 1, "t"); err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	if err := g.Gate(short, 1, "t"); err == nil {
		t.Error("stealth pacing should still be waiting when a 50ms deadline expires")
	}

	// Binding off afterwards clears the UA a looser posture shouldn't inject.
	off, _ := PostureFor(PostureOff)
	if ua := EffectiveUserAgent(Bind(ctx, off, SourceDefault)); ua != "" {
		t.Errorf("off posture must clear the UA, got %q", ua)
	}
	if _, _, ok := EffectiveFromContext(context.Background()); ok {
		t.Error("unbound context has no effective posture")
	}
}

func TestRolePostureContext(t *testing.T) {
	if RolePostureFromContext(context.Background()) != "" {
		t.Error("unbound role posture must be empty")
	}
	if got := RolePostureFromContext(WithRolePosture(context.Background(), "stealth")); got != "stealth" {
		t.Errorf("role posture = %q", got)
	}
}
