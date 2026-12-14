package opsecprofile

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"tester-harness/internal/governor"
	"tester-harness/internal/tlsprofile"
)

func TestVantageIdentityIsPerVantage(t *testing.T) {
	seed := []byte("instance-key")
	if got, want := NewVantageIdentity(seed, 7, ""), NewIdentity(seed, 7); got != want {
		t.Errorf("empty vantage identity = %+v, want engagement identity %+v", got, want)
	}
	if got, want := NewVantageIdentity(seed, 7, "default"), NewIdentity(seed, 7); got != want {
		t.Errorf("default vantage identity = %+v, want %+v", got, want)
	}
	kl := NewVantageIdentity(seed, 123456789, "kl")
	la := NewVantageIdentity(seed, 123456789, "la")
	if kl == la || kl.UserAgent == "" || la.UserAgent == "" {
		t.Fatalf("two vantages share an identity: %+v / %+v", kl, la)
	}
	if kl != NewVantageIdentity(seed, 123456789, "kl") {
		t.Error("vantage identity is not deterministic")
	}
	for _, id := range []Identity{kl, la} {
		if strings.Contains(id.UserAgent, "123456789") || strings.Contains(strings.ToLower(id.UserAgent), "harness") {
			t.Errorf("vantage identity leaks an internal id or fixed string: %+v", id)
		}
	}
}

func TestVantageProfileDerivation(t *testing.T) {
	seed := []byte("instance-key")
	prof := NewVantageProfile(seed, 42, "kl")
	if !reflect.DeepEqual(prof, NewVantageProfile(seed, 42, "kl")) {
		t.Error("vantage profile is not deterministic")
	}
	other := NewVantageProfile(seed, 42, "la")
	if prof.UserAgent == other.UserAgent || reflect.DeepEqual(prof, other) {
		t.Errorf("two vantages share a profile: %+v / %+v", prof, other)
	}
	if prof.Vantage != "kl" || prof.UserAgent == "" {
		t.Errorf("profile = %+v", prof)
	}
	if len(prof.HeaderOrder) != len(defaultHeaderOrder) {
		t.Fatalf("header order = %v, want %d entries", prof.HeaderOrder, len(defaultHeaderOrder))
	}
	seen := map[string]bool{}
	for _, h := range prof.HeaderOrder {
		if seen[h] {
			t.Errorf("header order has duplicate %q", h)
		}
		seen[h] = true
	}
	for _, h := range defaultHeaderOrder {
		if !seen[h] {
			t.Errorf("header order is missing %q", h)
		}
	}
	if _, ok := tlsprofile.For(prof.TLSProfile); !ok {
		t.Errorf("unknown TLS profile %q", prof.TLSProfile)
	}
	if !contains(H2ProfileNames(), prof.H2Profile) {
		t.Errorf("unknown H2 profile %q", prof.H2Profile)
	}
	if !contains(governor.Distributions(), prof.PacingDistribution) {
		t.Errorf("unknown pacing distribution %q", prof.PacingDistribution)
	}
	if prof.PacingScale < 1 || prof.PacingScale > 1.4 {
		t.Errorf("pacing scale = %v, want [1.0, 1.4]", prof.PacingScale)
	}
	if prof.HeaderCasing != HeaderCaseCanonical && prof.HeaderCasing != HeaderCaseLower {
		t.Errorf("header casing = %q", prof.HeaderCasing)
	}
	if got := NewVantageProfile(seed, 42, ""); got.Vantage != "default" {
		t.Errorf("empty vantage = %q, want default", got.Vantage)
	}
}

func contains(list []string, want string) bool {
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

func TestVantageContextAndToolEnv(t *testing.T) {
	if got := VantageFromContext(context.Background()); got != "default" {
		t.Errorf("bare vantage = %q, want default", got)
	}
	if got := VantageFromContext(WithVantage(context.Background(), " dmz ")); got != "dmz" {
		t.Errorf("bound vantage = %q", got)
	}
	if env := ToolEnv(context.Background()); env != nil {
		t.Errorf("no profile bound, ToolEnv = %v", env)
	}
	prof := VantageProfile{
		Vantage: "kl\n=bad", UserAgent: "ua", HeaderOrder: []string{"accept", "user-agent"},
		HeaderCasing: HeaderCaseLower, TLSProfile: "tls-a", H2Profile: "h2-a", PacingDistribution: "lognormal", PacingScale: 1.2,
	}
	ctx := WithVantageProfile(context.Background(), prof)
	got, ok := VantageProfileFromContext(ctx)
	if !ok || got.Vantage != prof.Vantage {
		t.Errorf("VantageProfileFromContext = %+v, %v", got, ok)
	}
	env := strings.Join(ToolEnv(ctx), "\n")
	for _, want := range []string{
		EnvVantage + "=kl--bad", EnvTLSProfile + "=tls-a", EnvH2Profile + "=h2-a",
		EnvHeaderOrder + "=accept,user-agent", EnvHeaderCasing + "=lower",
	} {
		if !strings.Contains(env, want) {
			t.Errorf("ToolEnv missing %q:\n%s", want, env)
		}
	}
	var nilCtx context.Context
	if _, ok := VantageProfileFromContext(nilCtx); ok {
		t.Error("nil context reported a profile")
	}
}

func TestVantagePacing(t *testing.T) {
	base := governor.Config{MinInterval: time.Second, Jitter: 500 * time.Millisecond}
	if got := VantagePacing(base, VantageProfile{PacingDistribution: "lognormal", PacingScale: 1.4}); got.MinInterval < base.MinInterval ||
		got.Jitter < base.Jitter || got.Distribution != "lognormal" {
		t.Errorf("scaled pacing = %+v", got)
	}
	if got := VantagePacing(governor.Config{}, VantageProfile{PacingScale: 1.4, PacingDistribution: "lognormal"}); got != (governor.Config{}) {
		t.Errorf("disabled pacing = %+v, want zero", got)
	}
	existing := governor.Config{MinInterval: time.Second, Jitter: 100 * time.Millisecond, Distribution: "bursty", MaxCallsPerEngagement: 5}
	if got := VantagePacing(existing, VantageProfile{PacingScale: 0.1, PacingDistribution: "lognormal"}); got.MinInterval < time.Second || got.Distribution != "bursty" || got.MaxCallsPerEngagement != 5 {
		t.Errorf("pacing should never weaken or override an explicit distribution: %+v", got)
	}
	capOnly := governor.Config{MaxCallsPerEngagement: 3}
	if got := VantagePacing(capOnly, VantageProfile{PacingScale: 1.4}); got.MaxCallsPerEngagement != 3 || got.MinInterval != 0 {
		t.Errorf("ceiling-only pacing changed: %+v", got)
	}
}

func TestShapeHeaderTemplate(t *testing.T) {
	lower := VantageProfile{HeaderCasing: HeaderCaseLower}
	canon := VantageProfile{HeaderCasing: HeaderCaseCanonical}
	for tmpl, want := range map[string]string{
		"User-Agent: {ua}":       "user-agent: {ua}",
		"user-agent: {ua}":       "user-agent: {ua}",
		"X-Custom-Header: value": "x-custom-header: value",
	} {
		if got := ShapeHeaderTemplate(tmpl, lower); got != want {
			t.Errorf("lower ShapeHeaderTemplate(%q) = %q, want %q", tmpl, got, want)
		}
	}
	if got := ShapeHeaderTemplate("user-agent: {ua}", canon); got != "User-Agent: {ua}" {
		t.Errorf("canonical = %q", got)
	}
	if got := ShapeHeaderTemplate("x-forwarded-for: a-b", canon); got != "X-Forwarded-For: a-b" {
		t.Errorf("canonical multiword = %q", got)
	}
	for _, tmpl := range []string{"{ua}", "bad name: x", "no colon"} {
		if got := ShapeHeaderTemplate(tmpl, lower); got != tmpl {
			t.Errorf("ShapeHeaderTemplate(%q) changed to %q", tmpl, got)
		}
	}
	if got := ShapeHeaderTemplate("User-Agent: {ua}", VantageProfile{}); got != "User-Agent: {ua}" {
		t.Errorf("empty casing changed template: %q", got)
	}
	// clearHeaderName empty part branch
	if got := canonicalHeaderName("x--y"); got != "X--Y" {
		t.Errorf("canonicalHeaderName = %q", got)
	}
}

func TestActiveStealthControlsBoundary(t *testing.T) {
	list := ActiveStealthControls()
	if len(list) < 8 {
		t.Fatalf("controls = %+v", list)
	}
	byID := map[string]StealthControl{}
	for _, c := range list {
		if c.ID == "" || c.Status == "" || c.Detail == "" {
			t.Errorf("incomplete control: %+v", c)
		}
		byID[c.ID] = c
	}
	for _, active := range []string{
		"per-vantage-user-agent", "header-order-casing-shaping", "per-vantage-tls-profile",
		"per-vantage-h2-profile", "pacing-distributions", "operator-proxy-chain",
	} {
		if byID[active].Status != "active" {
			t.Errorf("%s status = %q, want active", active, byID[active].Status)
		}
	}
	for _, out := range []string{"decoy-noise-generation", "redirector-hosting", "c2-and-implants", "real-persistence", "anti-forensics"} {
		c := byID[out]
		if c.Status == "active" || c.Status == "" {
			t.Errorf("OUT-of-bounds control %s is active: %+v", out, c)
		}
	}
	for _, prohibited := range []string{"c2-and-implants", "real-persistence", "anti-forensics"} {
		if byID[prohibited].Status != "prohibited" {
			t.Errorf("%s status = %q, want prohibited", prohibited, byID[prohibited].Status)
		}
	}
	if byID["cross-vantage-reuse"].Status != "gated" {
		t.Errorf("cross-vantage reuse = %+v, want gated", byID["cross-vantage-reuse"])
	}
	list[0].Status = "mutated"
	if ActiveStealthControls()[0].Status == "mutated" {
		t.Error("ActiveStealthControls returned the internal slice")
	}
}
