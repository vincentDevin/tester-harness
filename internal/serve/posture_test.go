package serve

import (
	"context"
	"errors"
	"strings"
	"testing"

	"go.uber.org/zap"

	"tester-harness/internal/opsecprofile"
	"tester-harness/internal/sandbox"
)

type fakeOpsec struct {
	opsec, role string
	err         error
}

func (f fakeOpsec) OpsecFor(context.Context, int64) (string, string, error) {
	return f.opsec, f.role, f.err
}

func TestPostureContextPicksStrictestSource(t *testing.T) {
	roles := func(role string) string {
		return map[string]string{"Recon": "stealth", "Loud": "off"}[role]
	}
	cases := []struct {
		name       string
		store      opsecLookup
		rolePost   string
		engagement int64
		wantName   string
		wantSrc    string
	}{
		{"nothing set", fakeOpsec{}, "", 1, opsecprofile.PostureOff, opsecprofile.SourceDefault},
		{"client role only, unbound call", fakeOpsec{opsec: "paranoid"}, "normal", 0, opsecprofile.PostureNormal, opsecprofile.SourceRole},
		{"engagement stricter than client role", fakeOpsec{opsec: "paranoid"}, "normal", 1, opsecprofile.PostureParanoid, opsecprofile.SourceEngagement},
		{"client role stricter than engagement", fakeOpsec{opsec: "off"}, "stealth", 1, opsecprofile.PostureStealth, opsecprofile.SourceRole},
		{"engagement role stricter", fakeOpsec{opsec: "normal", role: "Recon"}, "", 1, opsecprofile.PostureStealth, opsecprofile.SourceEngagementRole},
		{"loose engagement role ignored", fakeOpsec{opsec: "normal", role: "Loud"}, "", 1, opsecprofile.PostureNormal, opsecprofile.SourceEngagement},
		{"lookup error keeps client role", fakeOpsec{err: errors.New("db down")}, "stealth", 1, opsecprofile.PostureStealth, opsecprofile.SourceRole},
		{"no store keeps client role", nil, "normal", 1, opsecprofile.PostureNormal, opsecprofile.SourceRole},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			if tc.rolePost != "" {
				ctx = opsecprofile.WithRolePosture(ctx, tc.rolePost)
			}
			out := postureContext(tc.store, roles, "instance-key-id", zap.NewNop())(ctx, tc.engagement)
			p, src, ok := opsecprofile.EffectiveFromContext(out)
			if !ok || p.Name != tc.wantName || src != tc.wantSrc {
				t.Errorf("effective = %s from %q (ok=%v), want %s from %q", p.Name, src, ok, tc.wantName, tc.wantSrc)
			}
			if tc.engagement > 0 {
				got, bound := opsecprofile.IdentityFromContext(out)
				want := opsecprofile.NewIdentity([]byte("instance-key-id"), tc.engagement)
				if !bound || got != want {
					t.Errorf("identity = %+v (bound=%v), want %+v", got, bound, want)
				}
			}
		})
	}
}

func TestPostureContextBindsPerVantageProfile(t *testing.T) {
	ctx := sandbox.WithConfig(context.Background(), sandbox.Config{ContainerName: "box", Zone: "kl"})
	ctx = opsecprofile.WithRolePosture(ctx, "stealth")
	out := postureContext(fakeOpsec{}, nil, "instance-key-id", zap.NewNop())(ctx, 42)
	wantID := opsecprofile.NewVantageIdentity([]byte("instance-key-id"), 42, "kl")
	gotID, ok := opsecprofile.IdentityFromContext(out)
	if !ok || gotID != wantID {
		t.Errorf("identity = %+v (%v), want vantage identity %+v", gotID, ok, wantID)
	}
	if got := opsecprofile.VantageFromContext(out); got != "kl" {
		t.Errorf("vantage = %q, want kl", got)
	}
	profile, ok := opsecprofile.VantageProfileFromContext(out)
	if !ok || profile.Vantage != "kl" || profile.UserAgent != wantID.UserAgent {
		t.Errorf("profile = %+v (%v)", profile, ok)
	}
	if ua := opsecprofile.EffectiveUserAgent(out); ua != wantID.UserAgent || ua == "" {
		t.Errorf("effective UA = %q, want %q", ua, wantID.UserAgent)
	}
	// Another zone of the same engagement gets a different identity and UA.
	ctxLA := sandbox.WithConfig(context.Background(), sandbox.Config{ContainerName: "box", Zone: "la"})
	outLA := postureContext(fakeOpsec{}, nil, "instance-key-id", zap.NewNop())(ctxLA, 42)
	if got := opsecprofile.EffectiveUserAgent(outLA); got == ua(out) {
		t.Error("two vantages share an effective User-Agent")
	}
	env := strings.Join(opsecprofile.ToolEnv(out), "\n")
	if !strings.Contains(env, opsecprofile.EnvTLSProfile+"="+profile.TLSProfile) {
		t.Errorf("ToolEnv = %q", env)
	}
}

func ua(ctx context.Context) string { return opsecprofile.EffectiveUserAgent(ctx) }
